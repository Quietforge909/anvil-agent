//! Main's exact-input and recovery boundary for later turns of one audit.
//! Synthetic responses exercise persistence, not model review effectiveness.

use super::*;
use local_ai_memory::{
    BoundCompletionAuditGenerationTurnPreparation,
    BoundCompletionAuditGenerationTurnPreparationReceipt, CompletionAuditGenerationTurnDraft,
    CompletionAuditGenerationTurnPreparation,
};

fn preparation(
    platform: &mut CumulativePlatform,
    audit: &BoundCompletionAuditPreparationReceipt,
    context: &CumulativeBackgroundContextRequest,
    template: &CumulativeModelTurnSettings,
    ordinal: u16,
    at: i64,
) -> (
    CumulativeStagedCompletionAuditTurn,
    BoundCompletionAuditGenerationTurnPreparation,
    CumulativeToolCatalog,
) {
    let catalog = complete_catalog(at);
    let mut settings = template.clone();
    settings.idempotency_key = IdempotencyKey::new();
    settings.queued_at_ms = at;
    settings.must_start_by_ms = at + 10_000;
    let mut context = context.clone();
    context.observed_utc_ms = at;
    context.continuation =
        format!("Review the next bound slice, ordinal {ordinal}. This is a persistence fixture.");
    context.continuation_evidence_sha256 = platform
        .evidence()
        .put_bytes(context.continuation.as_bytes())
        .unwrap()
        .sha256;
    let staged = platform
        .stage_background_completion_audit_turn(
            &context,
            &settings,
            CumulativeModelTurnQueueIdentity {
                request_id: MessageId::new(),
                turn_id: ModelTurnId::new(),
                queued_event_id: EventId::new(),
            },
            &catalog,
            count_messages,
        )
        .unwrap();
    let retain = |label: &str| {
        platform
            .evidence()
            .put_bytes(label.as_bytes())
            .unwrap()
            .sha256
    };
    let generation = BoundCompletionAuditGenerationTurnPreparation {
        input_binding: staged.preparation.binding.clone(),
        generation: CompletionAuditGenerationTurnPreparation {
            generation_turn: CompletionAuditGenerationTurnDraft {
                audit_id: audit.request.audit_id,
                generation_ordinal: ordinal,
                model_turn_id: staged.preparation.binding.turn_id,
                request_id: staged.model_request.request_id,
                request_sha256: staged.preparation.binding.model_request_sha256,
                turn_kind_sha256: retain("fixture slice; no model effectiveness claim"),
                session_before_sha256: retain(&format!(
                    "fixture prior session at ordinal {ordinal}"
                )),
                requested_at_ms: at,
            },
            turn: staged.preparation.turn.clone(),
        },
    };
    (staged, generation, catalog)
}

fn assert_counts(platform: &CumulativePlatform, generations: usize, dispatches: usize) {
    let health = platform.verify().unwrap().memory_logical_integrity;
    assert_eq!(health.model_turn_bindings, generations + 1);
    assert_eq!(health.completion_audit_generation_turns, generations);
    assert_eq!(health.model_turn_dispatch_bindings, dispatches);
    assert_eq!(health.completion_candidates, 1);
    assert_eq!(health.completion_audit_requests, 1);
    assert_eq!(health.completion_audit_results, 0);
    assert_eq!(health.completion_verifications, 0);
}

pub(super) fn reject_unfinished_predecessor(
    platform: &mut CumulativePlatform,
    workbench: WorkbenchId,
    audit: &BoundCompletionAuditPreparationReceipt,
    context: &CumulativeBackgroundContextRequest,
    settings: &CumulativeModelTurnSettings,
) {
    let (_, proposal, catalog) = preparation(platform, audit, context, settings, 1, T0 + 11);
    assert!(
        platform
            .prepare_directory_task_completion_audit_generation_turn(
                workbench, audit, &proposal, &catalog,
            )
            .is_err()
    );
    assert_counts(platform, 0, 0);
}

fn recover(
    platform: &CumulativePlatform,
    staged: &CumulativeStagedCompletionAuditTurn,
    audit: &BoundCompletionAuditPreparationReceipt,
    bound: &BoundCompletionAuditGenerationTurnPreparationReceipt,
    model: &ModelIdentity,
    at: i64,
) -> CumulativeQueuedModelTurnReceipt {
    let fresh = complete_catalog(at);
    let recovered = platform
        .recover_completion_audit_generation_model_turn(staged, audit, bound, &fresh, model)
        .unwrap();
    assert_eq!(recovered.turn.binding, bound.turn.binding);
    assert_eq!(recovered.turn.request, bound.turn.request);
    assert_eq!(recovered.model_request, staged.model_request);
    assert_eq!(recovered.compiled_context, staged.compiled_context);
    assert_ne!(
        fresh.receipt().integrity_sha256,
        bound.turn.binding.catalog_integrity_sha256
    );
    let mut changed = bound.clone();
    changed.generation_turn.session_before_sha256 = Sha256Digest::hash(b"different prior slice");
    assert!(
        platform
            .recover_completion_audit_generation_model_turn(staged, audit, &changed, &fresh, model,)
            .is_err()
    );
    let mut changed = staged.clone();
    changed.model_request.reasoning_effort = ReasoningEffort::High;
    assert!(
        platform
            .recover_completion_audit_generation_model_turn(&changed, audit, bound, &fresh, model,)
            .is_err()
    );
    recovered
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) fn qualify(
    mut platform: CumulativePlatform,
    config: &PlatformConfig,
    workbench: WorkbenchId,
    candidate: &Path,
    audit: &BoundCompletionAuditPreparationReceipt,
    context: &CumulativeBackgroundContextRequest,
    settings: &CumulativeModelTurnSettings,
    readiness: Sha256Digest,
    first_staged: &CumulativeStagedCompletionAuditTurn,
) {
    let (staged, proposal, catalog) =
        preparation(&mut platform, audit, context, settings, 1, T0 + 20);
    assert_counts(&platform, 0, 1);
    let (_, too_early, early_catalog) =
        preparation(&mut platform, audit, context, settings, 1, T0 + 12);
    assert!(
        platform
            .prepare_directory_task_completion_audit_generation_turn(
                workbench,
                audit,
                &too_early,
                &early_catalog,
            )
            .is_err(),
        "A later turn cannot predate completion of its predecessor."
    );
    assert_counts(&platform, 0, 1);
    let mut reused_first = proposal.clone();
    reused_first.input_binding = first_staged.preparation.binding.clone();
    reused_first.generation.turn = first_staged.preparation.turn.clone();
    reused_first.generation.generation_turn.model_turn_id = audit.request.model_turn_id;
    reused_first.generation.generation_turn.request_id = first_staged.model_request.request_id;
    reused_first.generation.generation_turn.request_sha256 = audit.request.request_sha256;
    reused_first.generation.generation_turn.requested_at_ms = audit.request.requested_at_ms;
    assert!(
        platform
            .prepare_directory_task_completion_audit_generation_turn(
                workbench,
                audit,
                &reused_first,
                &complete_catalog(T0 + 8),
            )
            .is_err(),
        "The first audit turn cannot be relabeled as a later slice."
    );
    assert_counts(&platform, 0, 1);
    for mutate in [
        |p: &mut BoundCompletionAuditGenerationTurnPreparation| {
            p.input_binding.intent_sha256 = Sha256Digest::from_bytes([0; 32]);
        },
        |p: &mut BoundCompletionAuditGenerationTurnPreparation| {
            p.generation.generation_turn.generation_ordinal = 2;
        },
        |p: &mut BoundCompletionAuditGenerationTurnPreparation| {
            p.generation.generation_turn.request_id = MessageId::new();
        },
        |p: &mut BoundCompletionAuditGenerationTurnPreparation| {
            p.input_binding.node_id = PlanNodeId::new();
        },
    ] {
        let mut invalid = proposal.clone();
        mutate(&mut invalid);
        assert!(
            platform
                .prepare_directory_task_completion_audit_generation_turn(
                    workbench, audit, &invalid, &catalog,
                )
                .is_err()
        );
        assert_counts(&platform, 0, 1);
    }
    for modify in [
        |s: &mut CumulativeModelTurnSettings| s.reasoning_effort = ReasoningEffort::High,
        |s: &mut CumulativeModelTurnSettings| {
            s.selected_tools = vec![ToolName::parse("project.map").unwrap()];
        },
        |s: &mut CumulativeModelTurnSettings| {
            s.model_identity.artifact_sha256 = Sha256Digest::hash(b"foreign-model");
        },
    ] {
        let mut changed = settings.clone();
        modify(&mut changed);
        let (_, changed, changed_catalog) =
            preparation(&mut platform, audit, context, &changed, 1, T0 + 20);
        assert!(
            platform
                .prepare_directory_task_completion_audit_generation_turn(
                    workbench,
                    audit,
                    &changed,
                    &changed_catalog,
                )
                .is_err()
        );
        assert_counts(&platform, 0, 1);
    }
    let path = candidate.join("src/lib.rs");
    let original = fs::read(&path).unwrap();
    fs::write(&path, b"pub fn changed_during_audit() {}\n").unwrap();
    assert!(
        platform
            .prepare_directory_task_completion_audit_generation_turn(
                workbench, audit, &proposal, &catalog,
            )
            .is_err()
    );
    fs::write(&path, original).unwrap();
    let bound = platform
        .prepare_directory_task_completion_audit_generation_turn(
            workbench, audit, &proposal, &catalog,
        )
        .expect("commit input, scheduler turn and generation together");
    assert_counts(&platform, 1, 1);
    assert!(
        platform
            .apply_generated_directory_completion_audit(workbench, audit)
            .is_err(),
        "The first response cannot stand in for a complete sliced audit."
    );
    drop(platform);
    let mut platform = CumulativePlatform::open(config, T0 + 21).unwrap();
    assert_eq!(
        platform
            .prepare_directory_task_completion_audit_generation_turn(
                workbench, audit, &proposal, &catalog,
            )
            .unwrap(),
        bound
    );
    assert_eq!(
        recover(
            &platform,
            &staged,
            audit,
            &bound,
            &settings.model_identity,
            T0 + 21
        )
        .turn
        .head
        .status,
        ModelTurnStatus::Queued
    );
    let (_, duplicate, duplicate_catalog) =
        preparation(&mut platform, audit, context, settings, 1, T0 + 21);
    assert!(
        platform
            .prepare_directory_task_completion_audit_generation_turn(
                workbench,
                audit,
                &duplicate,
                &duplicate_catalog,
            )
            .is_err()
    );
    let (_, next, next_catalog) = preparation(&mut platform, audit, context, settings, 2, T0 + 22);
    assert!(
        platform
            .prepare_directory_task_completion_audit_generation_turn(
                workbench,
                audit,
                &next,
                &next_catalog,
            )
            .is_err()
    );
    assert_counts(&platform, 1, 1);

    let dispatch = CumulativeModelDispatchRequest {
        input_idempotency_key: bound.turn.binding.idempotency_key,
        expected_turn_id: bound.turn.binding.turn_id,
        execution_id: JobId::new(),
        dispatch_event_id: EventId::new(),
        runtime_readiness_evidence_sha256: readiness,
        occurred_at_ms: T0 + 22,
    };
    let mut adapter = ExactPreflightAdapter {
        identity: settings.model_identity.clone(),
        calls: 0,
    };
    let admitted = platform
        .admit_model_turn_dispatch(&dispatch, &mut adapter, &mut || false)
        .unwrap();
    drop(platform);
    let mut platform = CumulativePlatform::open(config, T0 + 23).unwrap();
    assert_eq!(
        recover(
            &platform,
            &staged,
            audit,
            &bound,
            &settings.model_identity,
            T0 + 23
        )
        .turn
        .head
        .status,
        ModelTurnStatus::Running
    );
    assert_eq!(
        platform
            .admit_model_turn_dispatch(&dispatch, &mut adapter, &mut || false)
            .unwrap()
            .binding,
        admitted.binding
    );
    assert_eq!(
        adapter.calls, 1,
        "Restart must not re-run preflight or inference."
    );
    let response = ModelResponse {
        request_id: staged.model_request.request_id,
        model: settings.model_identity.clone(),
        message: ModelMessage {
            role: ModelRole::Assistant,
            content: vec![ContentPart::Text(
                "synthetic slice response; no audit verdict".into(),
            )],
            reasoning_content: None,
            tool_calls: Vec::new(),
        },
        usage: TokenUsage {
            input_tokens: u64::from(staged.compiled_context.exact_input_tokens),
            output_tokens: 10,
        },
        finish_reason: FinishReason::Stop,
        incomplete_tool_calls: Vec::new(),
        retained_reasoning_sha256: None,
    };
    let response_sha = platform
        .evidence()
        .put_bytes(&serde_json::to_vec(&response).unwrap())
        .unwrap()
        .sha256;
    platform
        .record_model_turn_terminal_result(&ModelTurnTerminalResultDraft {
            execution_id: admitted.binding.execution_id,
            turn_id: bound.turn.binding.turn_id,
            request_id: bound.turn.binding.request_id,
            outcome: ModelTurnOutcome::Completed,
            response_evidence_sha256: Some(response_sha),
            failure_evidence_sha256: None,
            hosted_usage_evidence_sha256: None,
            cleanup_evidence_sha256: readiness,
            runtime_disposition: ModelRuntimeDisposition::StoppedCleanly,
            completed_at_ms: T0 + 24,
        })
        .unwrap();
    platform
        .settle_model_turn_terminal_result(&ModelTurnTerminalSettlement {
            execution_id: admitted.binding.execution_id,
            event_id: EventId::new(),
            notification_id: NotificationId::new(),
            occurred_at_ms: T0 + 24,
            rationale: "Synthetic slice response retained; overall audit remains open.".into(),
        })
        .unwrap();
    drop(platform);
    let mut platform = CumulativePlatform::open(config, T0 + 25).unwrap();
    let recovered = recover(
        &platform,
        &staged,
        audit,
        &bound,
        &settings.model_identity,
        T0 + 25,
    );
    assert_eq!(recovered.turn.head.status, ModelTurnStatus::Completed);
    let repeated = platform
        .prepare_directory_task_completion_audit_generation_turn(
            workbench, audit, &proposal, &catalog,
        )
        .unwrap();
    assert_eq!(repeated.turn.binding, bound.turn.binding);
    assert_eq!(repeated.turn.head, recovered.turn.head);
    let (_, next, next_catalog) = preparation(&mut platform, audit, context, settings, 2, T0 + 25);
    platform
        .prepare_directory_task_completion_audit_generation_turn(
            workbench,
            audit,
            &next,
            &next_catalog,
        )
        .expect("next slice follows its completed immediate predecessor");
    assert_counts(&platform, 2, 2);
    assert!(
        platform
            .apply_generated_directory_completion_audit(workbench, audit)
            .is_err()
    );
    let generations = platform
        .memory()
        .completion_audit_generation_turns(audit.request.audit_id)
        .unwrap();
    assert_eq!(generations.len(), 2);
    assert_eq!(generations[0], bound.generation_turn);
    assert_eq!(generations[1].generation_ordinal, 2);
}
