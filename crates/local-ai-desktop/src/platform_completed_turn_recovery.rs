//! Replay an already completed inference across a runtime restart. The exact
//! historical request/response remain immutable; tools use current authority.
use super::*;

impl CumulativeDirectoryToolControl<'_> {
    /// A restarted attached worker cannot replay an admitted request whose
    /// result was lost. Settle its exact execution before opening a new catalog.
    #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
    pub(crate) fn settle_orphaned_pending_attached_step<N:FnMut()->i64>(
        &mut self,
        runtime:&CumulativeToolRuntimeSession<'_, '_, SystemResolver,
            UreqDownloadTransport, PlaywrightProcessEngine, CumulativeResearchRuntime>,
        adapter:&mut LlamaCppResidentRuntime,
        now_ms:&mut N,
    )->Result<Option<CumulativeLocalAgentSessionStepReceipt>,CumulativePlatformError> {
        // Read and validate the ordinary session before borrowing its gateway.
        if self.current_agent_session()?.is_none_or(|s|s.record.pending_turn.is_none()) {return Ok(None);}
        let scope=self.agent_session_scope();let sessions=self.agent_sessions;
        let mut gateway=CumulativeResearchGatewayAccess::from_directory_control(self,runtime.research_parts().1.gateway_receipt())?;
        let recovered=settle_orphaned_attached_turn(&mut gateway,sessions,&scope,adapter,now_ms())?;
        drop(gateway);
        Ok(recovered.map(|mut receipt| {
            receipt.maintenance=CumulativeLocalMemoryMaintenanceReceipt::merge_cpu(None,self.cpu_workers.take_completed());receipt
        }))
    }

    /// Startup must not cancel or rebind inference that already has its
    /// exact retained completed result. The replay path validates it fully.
    pub fn pending_local_inference_is_completed(&self) -> Result<bool, CumulativePlatformError> {
        let Some(session) = self.current_agent_session()? else {
            return Ok(false);
        };
        let Some(pending) = session.record.pending_turn else {
            return Ok(false);
        };
        let Some(bound) = self
            .memory
            .bound_model_turn(pending.idempotency_key, self.evidence)?
        else {
            return Ok(false);
        };
        let Some(dispatch) = self
            .memory
            .bound_model_dispatch(bound.binding.turn_id, self.evidence)?
        else {
            return Ok(false);
        };
        Ok(dispatch.hosted_admission.is_none()
            && self
                .memory
                .model_turn_terminal_result(dispatch.execution_id, self.evidence)?
                .is_some_and(|terminal| terminal.outcome == ModelTurnOutcome::Completed))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(crate) fn replay_completed_pending_local_step<C, N>(
        &mut self,
        runtime: &mut CumulativeToolRuntimeSession<
            '_,
            '_,
            SystemResolver,
            UreqDownloadTransport,
            PlaywrightProcessEngine,
            CumulativeResearchRuntime,
        >,
        adapter: &mut LlamaCppResidentRuntime,
        runtime_readiness: Sha256Digest,
        counter: &C,
        now_ms: &mut N,
        cancelled: &mut dyn FnMut() -> bool,
        maintain_context: bool,
    ) -> Result<Option<CumulativeLocalAgentSessionStepReceipt>, CumulativePlatformError>
    where
        C: ExactModelRequestTokenCounter + Clone,
        N: FnMut() -> i64,
    {
        let Some(session) = self.current_agent_session()? else {
            return Ok(None);
        };
        let Some(pending) = session.record.pending_turn else {
            return Ok(None);
        };
        let Some(bound) = self
            .memory
            .bound_model_turn(pending.idempotency_key, self.evidence)?
        else {
            return Ok(None);
        };
        let Some(dispatch) = self
            .memory
            .bound_model_dispatch(bound.binding.turn_id, self.evidence)?
        else {
            return Ok(None);
        };
        let Some(terminal) = self
            .memory
            .model_turn_terminal_result(dispatch.execution_id, self.evidence)?
        else {
            return Ok(None);
        };
        // Undispatched, ambiguous, failed and hosted requests keep their
        // existing recovery paths. No execution is invented for them here.
        if terminal.outcome != ModelTurnOutcome::Completed || dispatch.hosted_admission.is_some() {
            return Ok(None);
        }
        let invalid = || CumulativePlatformError::InvalidAgentSessionContinuation;
        let intent: CumulativeLocalAgentTurnIntent =
            read_evidence_json(self.evidence, pending.intent_evidence_sha256)?;
        let old_catalog: CumulativeToolCatalogReceipt =
            read_evidence_json(self.evidence, bound.binding.catalog_receipt_sha256)?;
        let identity: ModelIdentity =
            read_evidence_json(self.evidence, bound.binding.model_identity_sha256)?;
        let request: ModelRequest =
            read_evidence_json(self.evidence, bound.binding.model_request_sha256)?;
        let compiled_context: CompiledRoleSeparatedContext = read_evidence_json(
            self.evidence,
            bound.binding.compiled_context_evidence_sha256,
        )?;
        let response_sha = terminal.response_evidence_sha256.ok_or_else(invalid)?;
        let response = read_retained_model_response(self.evidence, response_sha)?;
        validate_background_context_request(self.evidence, &intent.context_request)?;
        self.evidence.verify(runtime_readiness)?;
        self.evidence
            .verify(runtime.runtime_profile_evidence_sha256())?;
        let original_queue_context = self.background_request_with_tactical_plan(
            &intent.context_request,
            &runtime.open_drafts()?,
            runtime.catalog(),
        )?;
        let replay_intent_sha = model_turn_intent_with_receipt_sha256(
            WorkerLane::Background, &(&original_queue_context, &request.tools),
            &intent.settings, &old_catalog,
        )?;
        eprintln!("COMPLETED_TURN_RECOVERY_BINDINGS={}", serde_json::json!({
            "turn_id":terminal.turn_id,
            "queue_intent_matches":bound.binding.intent_sha256==replay_intent_sha,
            "original_queue_intent":bound.binding.intent_sha256,
            "reconstructed_queue_intent":replay_intent_sha,
            "session_surface_matches":intent.surface==session.record.surface,
            "runtime_profile_matches":old_catalog.runtime_profile_evidence_sha256==Some(intent.runtime_profile_evidence_sha256),
            "adapter_identity_matches":ModelAdapter::identity(adapter)==&identity,
            "scope_matches":bound.binding.task_id==self.initial_binding.task_id && bound.binding.node_id==self.initial_binding.node_id && bound.binding.plan_id==self.initial_binding.plan_id && bound.binding.plan_revision==self.initial_binding.plan_revision && bound.binding.plan_integrity_sha256==self.initial_binding.plan_integrity_sha256,
            "readiness_matches":dispatch.runtime_readiness_evidence_sha256==intent.runtime_readiness_evidence_sha256,
            "compiled_matches":compiled_context.integrity_sha256==bound.binding.compiled_context_integrity_sha256,
        }));
        if intent.version != 1
            || intent.settings.idempotency_key != pending.idempotency_key
            || intent.surface != session.record.surface
            || intent.surface.catalog_integrity_sha256 != old_catalog.integrity_sha256
            || old_catalog.integrity_sha256 != bound.binding.catalog_integrity_sha256
            || old_catalog.runtime_profile_evidence_sha256
                != Some(intent.runtime_profile_evidence_sha256)
            || old_catalog.catalog_revision != bound.binding.catalog_revision
            || bound.binding.intent_sha256
                != model_turn_intent_with_receipt_sha256(
                    WorkerLane::Background,
                    &(&original_queue_context, &request.tools),
                    &intent.settings,
                    &old_catalog,
                )?
            || bound.binding.task_id != self.initial_binding.task_id
            || bound.binding.node_id != self.initial_binding.node_id
            || bound.binding.plan_id != self.initial_binding.plan_id
            || bound.binding.plan_revision != self.initial_binding.plan_revision
            || bound.binding.plan_integrity_sha256 != self.initial_binding.plan_integrity_sha256
            || bound.binding.lane != WorkerLane::Background
            || bound.binding.maintenance.is_some()
            || intent.context_request.task_id != bound.binding.task_id
            || intent.context_request.node_id != bound.binding.node_id
            || identity != intent.settings.model_identity
            || ModelAdapter::identity(adapter) != &identity
            || dispatch.runtime_readiness_evidence_sha256
                != intent.runtime_readiness_evidence_sha256
            || dispatch.model_request_sha256 != bound.binding.model_request_sha256
            || dispatch.catalog_receipt_sha256 != bound.binding.catalog_receipt_sha256
            || dispatch.model_identity_sha256 != bound.binding.model_identity_sha256
            || dispatch.exact_preflight.is_none()
            || terminal.turn_id != bound.binding.turn_id
            || terminal.request_id != request.request_id
            || dispatch.request_id != request.request_id
            || response.request_id != request.request_id
            || response.message.role != ModelRole::Assistant
            || compiled_context.integrity_sha256 != bound.binding.compiled_context_integrity_sha256
        {
            return Err(invalid());
        }
        runtime
            .catalog()
            .verify_completed_turn_contract(&old_catalog)?;
        let (scope, focus) = model_tool_surface_context(
            self.memory,
            self.owner_id,
            self.initial_binding.task_id,
            self.initial_binding.node_id,
        )?;
        let mut surface =
            CumulativeModelToolSurface::restore(runtime.catalog(), scope, &focus, &intent.surface)?;
        surface.restore_pending_recommendation_visibility(&intent.settings.selected_tools);
        let mut expected_surface = intent.surface.clone();
        expected_surface.catalog_integrity_sha256 = runtime.catalog().receipt().integrity_sha256;
        let checklist_handoff = surface.uses_checklist()
            && intent.policy.effective_checklist_effort().is_some()
            && self.checklist_reasoning_handoff_pending()?;
        eprintln!("COMPLETED_TURN_RECOVERY_SURFACE={}", serde_json::json!({
            "surface_matches":surface.state()==expected_surface,
            "expected_selected":intent.settings.selected_tools,
            "restored_selected":checklist_runtime::checklist_step_selected_tools(surface.selected_tools(),intent.settings.tool_call_constraint.as_ref(),checklist_handoff)?,
            "historical_matches":intent.settings.historical_tool_names==surface.historical_tool_names(),
            "expected_historical":intent.settings.historical_tool_names,
            "restored_historical":surface.historical_tool_names(),
        }));
        // Transcript names belong to the frozen request, already authenticated
        // by its queue-intent and dispatch bindings above. Reconstructing them
        // from current resource admission can change inactive references. They
        // grant no execution authority; exact selected definitions, surface,
        // catalog contracts and current action grants remain checked separately.
        if surface.state() != expected_surface
            || intent.settings.selected_tools
                != checklist_runtime::checklist_step_selected_tools(
                    surface.selected_tools(),
                    intent.settings.tool_call_constraint.as_ref(),
                    checklist_handoff,
                )?
        {
            return Err(invalid());
        }
        let active = self.memory.active_goal_plan(self.initial_binding.task_id)?;
        let foreground_scope = ContextScope {
            owner_id: active.goal.owner_id,
            profile_id: active.goal.profile_id,
            project_id: active.goal.project_id,
            conversation_id: Some(active.goal.conversation_id),
        };
        if !self.memory.pending_inbox(&foreground_scope, 1)?.is_empty() {
            return Err(CumulativePlatformError::PendingOwnerFollowup);
        }
        // Retain both provenances; the completed model turn still belongs to
        // its original runtime. No readiness/catalog binding is rewritten.
        let proof = put_evidence_json(
            self.evidence,
            &serde_json::json!({
                "kind":"completed_pending_local_turn_replay_v1", "pending":pending,
                "original_session_evidence_sha256":session.evidence_sha256,
                "model_turn_id":terminal.turn_id, "execution_id":terminal.execution_id,
                "model_request_sha256":bound.binding.model_request_sha256,
                "model_response_sha256":response_sha,
                "original_catalog":old_catalog,
                "current_catalog":runtime.catalog().receipt(),
                "current_runtime_readiness_evidence_sha256":runtime_readiness,
                "inference_reexecuted":false, "tool_authority":"current_task_grants_and_runtime_pin",
            }),
        )?;
        let settlement = match bound.head.status {
            ModelTurnStatus::Completed => None,
            ModelTurnStatus::Running => Some(self.memory.settle_model_turn_terminal_result(
                &ModelTurnTerminalSettlement {
                    execution_id: terminal.execution_id,
                    event_id: EventId::new(),
                    notification_id: NotificationId::new(),
                    occurred_at_ms: terminal.completed_at_ms,
                    rationale:
                        "settle retained completed inference before exact action replay".into(),
                },
                self.evidence,
            )?),
            _ => return Err(invalid()),
        };
        let head = self.memory.model_turn_head(terminal.turn_id)?;
        let turn = CumulativeLocalBackgroundModelTurnReceipt {
            dispatch: CumulativeDispatchedModelTurnReceipt {
                binding: dispatch,
                request: bound.request.clone(),
                head,
            },
            queued: CumulativeQueuedModelTurnReceipt {
                compiled_context,
                model_request: request,
                turn: bound,
            },
            terminal,
            response: Some(response),
            settlement,
            replayed: true,
        };
        let step = self.apply_local_agent_turn(
            runtime,
            &mut surface,
            &intent.context_request,
            &intent.settings,
            &intent.policy,
            turn,
            adapter,
            runtime_readiness,
            counter,
            now_ms,
            cancelled,
        )?;
        if maintain_context {
            self.maintain_local_agent_step_context(
                &intent.context_request,
                &intent.settings,
                &step,
                adapter,
                now_ms,
                cancelled,
            );
        }
        let settled = self.current_agent_session()?.ok_or_else(invalid)?;
        Ok(Some(CumulativeLocalAgentSessionStepReceipt {
            maintenance: CumulativeLocalMemoryMaintenanceReceipt::merge_cpu(
                None,
                self.cpu_workers.take_completed(),
            ),
            step,
            surface: surface.state(),
            session: settled.record,
            session_evidence_sha256: settled.evidence_sha256,
            replayed_pending_turn: true,
            completed_turn_recovery_evidence_sha256: Some(proof.sha256),
        }))
    }
}

#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
fn settle_orphaned_attached_turn(
    gateway:&mut CumulativeResearchGatewayAccess<'_>,
    sessions:&CumulativeAgentSessionStore,
    scope:&CumulativeAgentSessionScope,
    adapter:&mut LlamaCppResidentRuntime,
    observed_at_ms:i64,
)->Result<Option<CumulativeLocalAgentSessionStepReceipt>,CumulativePlatformError> {
        let Some(session)=sessions.load(gateway.evidence,scope)? else{return Ok(None)};
        let Some(pending)=session.record.pending_turn else{return Ok(None)};
        let Some(bound)=gateway.memory.bound_model_turn(pending.idempotency_key,gateway.evidence)? else{return Ok(None)};
        let Some(dispatch)=gateway.memory.bound_model_dispatch(bound.binding.turn_id,gateway.evidence)? else{return Ok(None)};
        if dispatch.hosted_admission.is_some()||dispatch.exact_preflight.is_none()
            ||!matches!(bound.head.status,ModelTurnStatus::Running|ModelTurnStatus::Failed) {return Ok(None);}
        let prior=gateway.memory.model_turn_terminal_result(dispatch.execution_id,gateway.evidence)?;
        if let Some(terminal)=&prior {
            if terminal.outcome!=ModelTurnOutcome::Failed||terminal.response_evidence_sha256.is_some() {return Ok(None);}
            let Some(failure_sha)=terminal.failure_evidence_sha256 else{return Ok(None)};
            let failure:Value=read_evidence_json(gateway.evidence,failure_sha)?;
            if failure["schema"]!="local-ai.attached-model-failure.v1"
                ||failure["disposition"]!="dispatched_outcome_unknown"
                ||failure["original_request_replayed"]!=false
                ||failure["execution_id"]!=serde_json::json!(dispatch.execution_id)
                ||failure["request_id"]!=serde_json::json!(dispatch.request_id) {return Ok(None);}
        }
        let invalid=||CumulativePlatformError::InvalidAgentSessionContinuation;
        let intent:CumulativeLocalAgentTurnIntent=read_evidence_json(gateway.evidence,pending.intent_evidence_sha256)?;
        let old_catalog:CumulativeToolCatalogReceipt=read_evidence_json(gateway.evidence,bound.binding.catalog_receipt_sha256)?;
        let identity:ModelIdentity=read_evidence_json(gateway.evidence,bound.binding.model_identity_sha256)?;
        let request:ModelRequest=read_evidence_json(gateway.evidence,bound.binding.model_request_sha256)?;
        let compiled_context:CompiledRoleSeparatedContext=read_evidence_json(gateway.evidence,bound.binding.compiled_context_evidence_sha256)?;
        if intent.version!=1||intent.settings.idempotency_key!=pending.idempotency_key
            ||intent.surface!=session.record.surface
            ||intent.surface.catalog_integrity_sha256!=old_catalog.integrity_sha256
            ||old_catalog.integrity_sha256!=bound.binding.catalog_integrity_sha256
            ||old_catalog.catalog_revision!=bound.binding.catalog_revision
            ||old_catalog.runtime_profile_evidence_sha256!=Some(intent.runtime_profile_evidence_sha256)
            ||identity!=intent.settings.model_identity||ModelAdapter::identity(adapter)!=&identity
            ||bound.binding.task_id!=scope.task_id
            ||bound.binding.node_id!=scope.node_id
            ||bound.binding.plan_id!=scope.plan_id
            ||bound.binding.plan_revision!=scope.plan_revision
            ||bound.binding.plan_integrity_sha256!=scope.plan_integrity_sha256
            ||bound.binding.lane!=WorkerLane::Background||bound.binding.maintenance.is_some()
            ||intent.context_request.task_id!=bound.binding.task_id
            ||intent.context_request.node_id!=bound.binding.node_id
            ||dispatch.turn_id!=bound.binding.turn_id||dispatch.request_id!=request.request_id
            ||dispatch.model_request_sha256!=bound.binding.model_request_sha256
            ||dispatch.model_identity_sha256!=bound.binding.model_identity_sha256
            ||dispatch.catalog_receipt_sha256!=bound.binding.catalog_receipt_sha256
            ||dispatch.runtime_readiness_evidence_sha256!=intent.runtime_readiness_evidence_sha256
            ||compiled_context.integrity_sha256!=bound.binding.compiled_context_integrity_sha256
            ||prior.as_ref().is_some_and(|terminal|terminal.turn_id!=bound.binding.turn_id||terminal.request_id!=request.request_id)
            ||(prior.is_none()&&bound.head.status!=ModelTurnStatus::Running) {return Err(invalid());}
        gateway.evidence.verify(intent.runtime_readiness_evidence_sha256)?;
        let terminal=if let Some(terminal)=prior {terminal}else {
            record_in_doubt_local_model_turn(gateway,adapter,&dispatch,observed_at_ms)?
        };
        let settlement=if gateway.memory.model_turn_head(terminal.turn_id)?.status==ModelTurnStatus::Running {
            Some(gateway.settle_model_turn_terminal_result(&ModelTurnTerminalSettlement {
                execution_id:terminal.execution_id,event_id:EventId::new(),notification_id:NotificationId::new(),
                occurred_at_ms:terminal.completed_at_ms,
                rationale:"settle the exact orphaned attached request without replaying inference or partial output".into(),
            })?)
        }else{None};
        let head=gateway.memory.model_turn_head(terminal.turn_id)?;
        if head.status!=ModelTurnStatus::Failed{return Err(invalid());}
        let settled=sessions.settle_turn(gateway.evidence,scope,
            session.record.surface.clone(),Some(pending.idempotency_key),
            CumulativeAgentSessionStep::ModelTerminal {model_turn_id:terminal.turn_id,
                outcome:terminal.outcome,failure_evidence_sha256:terminal.failure_evidence_sha256},
            terminal.completed_at_ms)?;
        let outcome=CumulativeLocalAgentStepOutcome::ModelTerminal {outcome:terminal.outcome,
            failure_evidence_sha256:terminal.failure_evidence_sha256};
        Ok(Some(CumulativeLocalAgentSessionStepReceipt {
            maintenance:None,
            step:CumulativeLocalAgentStepReceipt {
                turn:CumulativeLocalBackgroundModelTurnReceipt {
                    queued:CumulativeQueuedModelTurnReceipt {compiled_context,model_request:request,turn:bound.clone()},
                    dispatch:CumulativeDispatchedModelTurnReceipt {binding:dispatch,request:bound.request,head},
                    terminal,response:None,settlement,replayed:true,
                },outcome,session_evidence_sha256:settled.evidence_sha256,
            },surface:session.record.surface,session:settled.record,
            session_evidence_sha256:settled.evidence_sha256,replayed_pending_turn:true,
            completed_turn_recovery_evidence_sha256:None,
        }))
}

#[cfg(all(test,windows))]
#[path="platform_attached_orphan_tests.rs"]
mod attached_orphan_tests;
