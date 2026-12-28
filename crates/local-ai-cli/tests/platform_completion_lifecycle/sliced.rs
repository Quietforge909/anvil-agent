//! Exercises native persistence and protocol enforcement with synthetic replies.
//! The fixture counter measures serialized messages, not a live model tokenizer.

use super::*;
use local_ai_cli::platform::{
    CumulativeSlicedAuditState, CumulativeSlicedAuditWork, CumulativeStagedSlicedAuditTurn,
};
use local_ai_controller::{
    CodingSlicedAuditConfig, CodingSlicedAuditModelConfig, CodingSlicedAuditSession,
    CodingSlicedAuditSessionStatus, CodingSlicedAuditSource, build_sliced_audit_manifest,
};
use local_ai_core::ModelRequestDraft;
use local_ai_memory::{
    BoundCompletionAuditGenerationTurnPreparation, CompletionAuditGenerationTurnDraft,
    CompletionAuditGenerationTurnPreparation,
};
use local_ai_tools::AgentCandidateCheckpoint;
use serde_json::{Value, json};

fn retain(platform: &CumulativePlatform, value: &impl Serialize) -> Sha256Digest {
    platform
        .evidence()
        .put_bytes(&serde_json::to_vec(value).unwrap())
        .unwrap()
        .sha256
}

fn read<T: serde::de::DeserializeOwned>(platform: &CumulativePlatform, sha: Sha256Digest) -> T {
    let receipt = platform.evidence().verify(sha).unwrap();
    serde_json::from_slice(
        &platform
            .evidence()
            .read_verified(sha, receipt.bytes, 256 * 1024 * 1024)
            .unwrap(),
    )
    .unwrap()
}

fn assert_source(platform: &CumulativePlatform, state: &CumulativeSlicedAuditState) {
    let work: CumulativeSlicedAuditWork = read(platform, state.work_evidence_sha256);
    let source: CodingSlicedAuditSource = read(platform, work.source_sha256);
    let file = |path: &str| source.files.iter().find(|file| file.path == path).unwrap();
    assert!(
        file("src/lib.rs")
            .before_content
            .as_ref()
            .unwrap()
            .contains("42")
    );
    assert!(
        file("src/lib.rs")
            .after_content
            .as_ref()
            .unwrap()
            .contains("43")
    );
    assert!(file("src/obsolete.rs").before_content.is_some());
    assert!(file("src/obsolete.rs").after_content.is_none());
    assert!(file("src/extra.rs").before_content.is_none());
    assert!(file("src/extra.rs").after_content.is_some());
    let unchanged = file("README.md");
    assert_eq!(unchanged.before_content, unchanged.after_content);
    assert_eq!(unchanged.before_mode, unchanged.after_mode);
    assert!(state.session.manifest.slices.len() >= 3);
}

#[allow(clippy::too_many_arguments)]
fn first_audit(
    platform: &mut CumulativePlatform,
    workbench: WorkbenchId,
    checkpoint: &AgentCandidateCheckpoint,
    audit_id: CompletionAuditId,
    staged: &CumulativeStagedSlicedAuditTurn,
    state: &CumulativeSlicedAuditState,
    catalog: &CumulativeToolCatalog,
    at: i64,
) -> BoundCompletionAuditPreparationReceipt {
    let work: CumulativeSlicedAuditWork = read(platform, state.work_evidence_sha256);
    let candidate_id = CompletionCandidateId::new();
    let submitted = platform
        .submit_directory_task(
            workbench,
            &AgentWorkflowSubmissionRequest {
                completion_candidate_id: candidate_id,
                verifying_transition_event_id: EventId::new(),
                requirements_sha256: work.requirements_sha256,
                artifact_diff_sha256: checkpoint.evidence_sha256,
                unresolved_observations_sha256: work.unresolved_observations_sha256,
                deterministic_checks_sha256: work.deterministic_checks_sha256,
                audit_packet_sha256: staged.staged.preparation.binding.model_request_sha256,
                repair_problem_id: None,
                repair_attempt_id: None,
                submitted_at_ms: at,
            },
        )
        .unwrap();
    assert_eq!(
        submitted.frozen_material_sha256,
        work.candidate_material_sha256
    );
    let qualification = platform
        .settle_directory_task_qualification(
            workbench,
            &AgentWorkflowQualificationRequest {
                completion_candidate_id: candidate_id,
                proposal: completion_validation_proposal(),
                results: vec![AgentValidationCheckResult {
                    check_label: "connected-project-test".into(),
                    authorized_check_key: "project-test".into(),
                    passed: true,
                    evidence_sha256: work.deterministic_checks_sha256,
                    observed_at_ms: at,
                }],
                return_to_work_event_id: EventId::new(),
                settled_at_ms: at,
            },
        )
        .unwrap();
    assert!(qualification.passed);
    assert_eq!(qualification.status, WorkbenchStatus::Auditing);
    platform
        .prepare_directory_task_completion_audit(
            workbench,
            &BoundCompletionAuditPreparation {
                completion: CompletionAuditPreparation {
                    candidate: submitted.candidate,
                    turn: staged.staged.preparation.turn.clone(),
                    request: CompletionAuditRequestDraft {
                        audit_id,
                        candidate_id,
                        model_turn_id: staged.staged.preparation.binding.turn_id,
                        model_identity_sha256: staged
                            .staged
                            .preparation
                            .binding
                            .model_identity_sha256,
                        runtime_identity_sha256: retain(
                            platform,
                            &json!({"runtime":"synthetic-cpu-audit"}),
                        ),
                        request_sha256: staged.staged.preparation.binding.model_request_sha256,
                        requested_at_ms: at,
                    },
                },
                input_binding: staged.staged.preparation.binding.clone(),
            },
            catalog,
        )
        .unwrap()
}

fn generation(
    staged: &CumulativeStagedSlicedAuditTurn,
    audit_id: CompletionAuditId,
    at: i64,
) -> BoundCompletionAuditGenerationTurnPreparation {
    BoundCompletionAuditGenerationTurnPreparation {
        generation: CompletionAuditGenerationTurnPreparation {
            generation_turn: CompletionAuditGenerationTurnDraft {
                audit_id,
                generation_ordinal: staged.generation_ordinal,
                model_turn_id: staged.staged.preparation.binding.turn_id,
                request_id: staged.staged.model_request.request_id,
                request_sha256: staged.staged.preparation.binding.model_request_sha256,
                turn_kind_sha256: staged.turn_kind_sha256,
                session_before_sha256: staged.session_before_sha256,
                requested_at_ms: at,
            },
            turn: staged.staged.preparation.turn.clone(),
        },
        input_binding: staged.staged.preparation.binding.clone(),
    }
}

fn response(state: &CumulativeSlicedAuditState, repair: bool) -> (Value, FinishReason, bool) {
    if state.session.status == CodingSlicedAuditSessionStatus::ReadyToReconcile {
        if repair && state.correction.is_none() {
            return (
                json!({"disposition":"no_issue_found"}),
                FinishReason::Stop,
                false,
            );
        }
        return (
            if repair {
                json!({"disposition":"repair_required","finding_labels":state.session.model_finding_labels().unwrap()})
            } else {
                json!({"disposition":"no_issue_found"})
            },
            FinishReason::Stop,
            true,
        );
    }
    let spans = state.session.model_span_labels().unwrap();
    let findings = if repair && state.session.reviews.is_empty() {
        json!([{"category":"integration_gap","severity":"high","causal_description":"Synthetic disconnected path finding.",
            "affected_requirement":"success-criterion-1","causal_symbol_span_labels":spans[..1],
            "evidence_span_labels":spans[..1],"proposed_repair":"Connect the reviewed path and re-run its integration check."}])
    } else {
        json!([])
    };
    let mut review = json!({"schema_version":1,"observed_span_labels":spans,"logic_note":"Synthetic fixture reviewed the supplied source spans.",
        "unresolved_context":[],"findings":findings});
    // The observation ordinal is not a retired fixed retry limit: the fifth
    // malformed response is still corrected within this one candidate audit.
    if state.applied_turns < 5 {
        if state.applied_turns == 4 {
            return (review, FinishReason::OutputLimit, false);
        }
        review["observed_span_labels"] = json!(["invented-span"]);
        return (review, FinishReason::Stop, false);
    }
    (review, FinishReason::Stop, true)
}

fn missing_evidence_stays_missing(
    platform: &CumulativePlatform,
    audit: &BoundCompletionAuditPreparationReceipt,
    sha: Sha256Digest,
) {
    let path = platform.evidence().object_path(sha);
    let saved = path.with_extension("missing-fixture");
    fs::rename(&path, &saved).unwrap();
    let result = platform.sliced_completion_audit_progress(audit);
    let healed = path.exists();
    fs::rename(saved, path).unwrap();
    assert!(
        result.is_err(),
        "missing retained audit evidence must prevent replay"
    );
    assert!(
        !healed,
        "validation must not regenerate a missing evidence input"
    );
}

fn reject_forged_source(
    platform: &mut CumulativePlatform,
    state: &CumulativeSlicedAuditState,
    context: &CumulativeBackgroundContextRequest,
    template: &CumulativeModelTurnSettings,
) {
    for before in [true, false] {
        let mut work: CumulativeSlicedAuditWork = read(platform, state.work_evidence_sha256);
        let mut source: CodingSlicedAuditSource = read(platform, work.source_sha256);
        let path = if before {
            "src/obsolete.rs"
        } else {
            "src/extra.rs"
        };
        let file = source
            .files
            .iter_mut()
            .find(|file| file.path == path)
            .unwrap();
        let text = "pub fn fabricated_source() -> u32 { 999 }\n";
        let sha = platform
            .evidence()
            .put_bytes(text.as_bytes())
            .unwrap()
            .sha256;
        if before {
            file.before_content = Some(text.into());
            file.before_sha256 = Some(sha);
            file.before_bytes = Some(text.len() as u64);
        } else {
            file.after_content = Some(text.into());
            file.after_sha256 = Some(sha);
            file.after_bytes = Some(text.len() as u64);
        }
        work.source_sha256 = retain(platform, &source);
        work.packet.sliced_audit_source_sha256 = Some(work.source_sha256);
        work.initial_session = CodingSlicedAuditSession::new(
            work.initial_session.audit_id,
            retain(platform, &work.packet),
            build_sliced_audit_manifest(
                &source,
                &work.packet.acceptance_criteria,
                &work.packet.candidate.deterministic_checks,
                &work.packet.candidate.unresolved_observations,
                work.config,
            )
            .unwrap(),
        )
        .unwrap();
        let mut forged = state.clone();
        forged.session = work.initial_session.clone();
        forged.work_evidence_sha256 = retain(platform, &work);
        assert!(
            matches!(
                platform.stage_sliced_completion_audit_turn(
                    context,
                    &forged,
                    template,
                    CumulativeModelTurnQueueIdentity {
                        request_id: MessageId::new(),
                        turn_id: ModelTurnId::new(),
                        queued_event_id: EventId::new()
                    },
                    &complete_catalog(template.queued_at_ms),
                    &|draft: &ModelRequestDraft| count_messages(&draft.messages)
                ),
                Err(CumulativePlatformError::InvalidCompletionAuditResponse(_))
            ),
            "internally consistent invented source cannot replace frozen evidence"
        );
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) fn qualify(
    mut platform: CumulativePlatform,
    config: &PlatformConfig,
    workbench: WorkbenchId,
    checkpoint: &AgentCandidateCheckpoint,
    context: &CumulativeBackgroundContextRequest,
    template: &CumulativeModelTurnSettings,
    output_tokens: u32,
    repair: bool,
) {
    let audit_id = CompletionAuditId::new();
    let mut state = platform
        .create_sliced_completion_audit(
            workbench,
            checkpoint,
            audit_id,
            retain(
                &platform,
                &json!(["success-criterion-1", "expected-artifact-1"]),
            ),
            retain(&platform, &json!({"synthetic_connected_check":"passed"})),
            retain(&platform, &json!([])),
            CodingSlicedAuditConfig::default(),
            CodingSlicedAuditModelConfig {
                reasoning_effort: template.reasoning_effort,
                max_audit_reasoning_tokens_per_turn: template.max_reasoning_tokens,
                sampling: template.sampling,
                max_output_tokens_per_turn: output_tokens,
                context_budget_tokens: 32_768,
            },
        )
        .unwrap();
    assert_source(&platform, &state);
    reject_forged_source(&mut platform, &state, context, template);
    let large = checkpoint.snapshot.total_bytes > 512 * 1024;
    if state.session.manifest.slices.len() > 10 {
        assert!(large);
    }
    let mut audit: Option<BoundCompletionAuditPreparationReceipt> = None;
    let mut adapter = ExactPreflightAdapter {
        identity: template.model_identity.clone(),
        calls: 0,
    };
    while state.session.status != CodingSlicedAuditSessionStatus::Settled {
        assert!(
            usize::from(state.applied_turns) < state.session.manifest.slices.len() + 8,
            "fixture must terminate"
        );
        let at = T0 + 20 + i64::from(state.applied_turns) * 10;
        let mut settings = template.clone();
        settings.idempotency_key = IdempotencyKey::new();
        settings.queued_at_ms = at;
        settings.must_start_by_ms = at + 5_000;
        let mut context = context.clone();
        context.observed_utc_ms = at;
        let catalog = complete_catalog(at);
        if let Some(budget) = settings.max_reasoning_tokens {
            let mut tampered = settings.clone();
            tampered.max_reasoning_tokens = Some(budget + 1);
            assert!(
                matches!(
                    platform.stage_sliced_completion_audit_turn(
                        &context,
                        &state,
                        &tampered,
                        CumulativeModelTurnQueueIdentity {
                            request_id: MessageId::new(),
                            turn_id: ModelTurnId::new(),
                            queued_event_id: EventId::new(),
                        },
                        &catalog,
                        &|draft: &ModelRequestDraft| count_messages(&draft.messages),
                    ),
                    Err(CumulativePlatformError::InvalidCompletionAuditResponse(_))
                ),
                "a changed declared cap must not be accepted just because it clamps to the same budget"
            );
        }
        let staged = platform
            .stage_sliced_completion_audit_turn(
                &context,
                &state,
                &settings,
                CumulativeModelTurnQueueIdentity {
                    request_id: MessageId::new(),
                    turn_id: ModelTurnId::new(),
                    queued_event_id: EventId::new(),
                },
                &catalog,
                &|draft: &ModelRequestDraft| count_messages(&draft.messages),
            )
            .unwrap();
        assert!(staged.staged.model_request.tools.is_empty());
        assert!(staged.staged.model_request.output_constraint.is_some());
        let output_limit =
            if state.session.status == CodingSlicedAuditSessionStatus::ReadyToReconcile {
                4_096
            } else {
                8_192
            };
        let expected_output = output_tokens.min(output_limit);
        assert_eq!(
            staged.staged.model_request.max_output_tokens,
            expected_output
        );
        assert_eq!(
            staged.staged.model_request.reasoning_effort,
            template.reasoning_effort
        );
        assert_eq!(staged.staged.model_request.sampling, template.sampling);
        assert_eq!(
            staged.staged.model_request.max_reasoning_tokens,
            template
                .max_reasoning_tokens
                .map(|budget| budget.min(expected_output / 2))
        );
        if large {
            assert!(
                u64::from(staged.staged.compiled_context.exact_input_tokens)
                    < checkpoint.snapshot.total_bytes
            );
        }
        let bound_generation = if let Some(audit) = &audit {
            Some(
                platform
                    .prepare_directory_task_completion_audit_generation_turn(
                        workbench,
                        audit,
                        &generation(&staged, audit_id, at),
                        &catalog,
                    )
                    .unwrap(),
            )
        } else {
            audit = Some(first_audit(
                &mut platform,
                workbench,
                checkpoint,
                audit_id,
                &staged,
                &state,
                &catalog,
                at,
            ));
            None
        };
        let audit = audit.as_ref().unwrap();
        drop(platform);
        platform = CumulativePlatform::open(config, at + 1).unwrap();
        assert_eq!(
            platform.sliced_completion_audit_progress(audit).unwrap(),
            state
        );
        // A partial slice can never enter the single-response settlement path.
        assert!(
            platform
                .apply_generated_directory_completion_audit(workbench, audit)
                .is_err()
        );
        assert!(
            platform
                .apply_generated_directory_sliced_completion_audit(workbench, audit)
                .is_err()
        );
        if let Some(bound) = &bound_generation {
            let recovered = platform
                .recover_completion_audit_generation_model_turn(
                    &staged.staged,
                    audit,
                    bound,
                    &complete_catalog(at + 1),
                    &settings.model_identity,
                )
                .unwrap();
            assert_eq!(recovered.turn.head.status, ModelTurnStatus::Queued);
        } else {
            let recovered = platform
                .recover_completion_audit_model_turn(
                    &staged.staged,
                    audit,
                    &complete_catalog(at + 1),
                    &settings.model_identity,
                )
                .unwrap();
            assert_eq!(recovered.turn.head.status, ModelTurnStatus::Queued);
            let work: CumulativeSlicedAuditWork = read(&platform, state.work_evidence_sha256);
            for sha in [
                state.work_evidence_sha256,
                work.source_sha256,
                work.initial_session.packet_sha256,
                work.requirements_sha256,
                work.initial_shadow_receipt_sha256,
                staged.input_evidence_sha256,
                staged.session_before_sha256,
            ] {
                missing_evidence_stays_missing(&platform, audit, sha);
            }
        }
        let dispatch = CumulativeModelDispatchRequest {
            input_idempotency_key: settings.idempotency_key,
            expected_turn_id: staged.staged.preparation.binding.turn_id,
            execution_id: JobId::new(),
            dispatch_event_id: EventId::new(),
            runtime_readiness_evidence_sha256: retain(
                &platform,
                &json!({"readiness":"cpu-fixture","turn":state.applied_turns}),
            ),
            occurred_at_ms: at + 2,
        };
        let admitted = platform
            .admit_model_turn_dispatch(&dispatch, &mut adapter, &mut || false)
            .unwrap();
        drop(platform);
        platform = CumulativePlatform::open(config, at + 3).unwrap();
        assert_eq!(
            platform.sliced_completion_audit_progress(audit).unwrap(),
            state
        );
        assert_eq!(
            platform
                .admit_model_turn_dispatch(&dispatch, &mut adapter, &mut || false)
                .unwrap()
                .binding,
            admitted.binding
        );
        assert_eq!(adapter.calls, usize::from(state.applied_turns) + 1);
        let (body, finish_reason, accepted) = response(&state, repair);
        let response_sha = retain(
            &platform,
            &ModelResponse {
                request_id: staged.staged.model_request.request_id,
                model: settings.model_identity.clone(),
                message: ModelMessage {
                    role: ModelRole::Assistant,
                    content: vec![ContentPart::Text(body.to_string())],
                    reasoning_content: None,
                    tool_calls: Vec::new(),
                },
                usage: TokenUsage {
                    input_tokens: u64::from(staged.staged.compiled_context.exact_input_tokens),
                    output_tokens: 20,
                },
                finish_reason,
                incomplete_tool_calls: Vec::new(),
                retained_reasoning_sha256: None,
            },
        );
        platform
            .record_model_turn_terminal_result(&ModelTurnTerminalResultDraft {
                execution_id: admitted.binding.execution_id,
                turn_id: admitted.binding.turn_id,
                request_id: admitted.binding.request_id,
                outcome: ModelTurnOutcome::Completed,
                response_evidence_sha256: Some(response_sha),
                failure_evidence_sha256: None,
                hosted_usage_evidence_sha256: None,
                cleanup_evidence_sha256: dispatch.runtime_readiness_evidence_sha256,
                runtime_disposition: ModelRuntimeDisposition::StoppedCleanly,
                completed_at_ms: at + 4,
            })
            .unwrap();
        // Persisted terminal output is recovered before the scheduler result.
        drop(platform);
        platform = CumulativePlatform::open(config, at + 5).unwrap();
        assert_eq!(
            platform.sliced_completion_audit_progress(audit).unwrap(),
            state
        );
        platform
            .settle_model_turn_terminal_result(&ModelTurnTerminalSettlement {
                execution_id: admitted.binding.execution_id,
                event_id: EventId::new(),
                notification_id: NotificationId::new(),
                occurred_at_ms: at + 4,
                rationale: "Synthetic response retained; audit coverage remains controller owned."
                    .into(),
            })
            .unwrap();
        drop(platform);
        platform = CumulativePlatform::open(config, at + 6).unwrap();
        let next = platform.sliced_completion_audit_progress(audit).unwrap();
        assert_eq!(next.applied_turns, state.applied_turns + 1);
        assert_eq!(next.last_response_sha256, Some(response_sha));
        if accepted {
            assert_ne!(next.session, state.session);
        } else {
            assert_eq!(next.session, state.session);
            assert_eq!(next.response_corrections, state.response_corrections + 1);
        }
        missing_evidence_stays_missing(&platform, audit, response_sha);
        assert_eq!(
            platform.sliced_completion_audit_progress(audit).unwrap(),
            next
        );
        let health = platform.verify().unwrap().memory_logical_integrity;
        assert_eq!(health.completion_candidates, 1);
        assert_eq!(health.completion_audit_requests, 1);
        assert_eq!(health.completion_audit_results, 0);
        assert_eq!(health.completion_verifications, 0);
        assert_eq!(
            health.model_turn_dispatch_bindings,
            usize::from(next.applied_turns)
        );
        state = next;
    }
    let audit = audit.unwrap();
    assert_eq!(state.response_corrections, if repair { 6 } else { 5 });
    assert_eq!(
        state.session.reviews.len(),
        state.session.manifest.slices.len()
    );
    let applied = platform
        .apply_generated_directory_sliced_completion_audit(workbench, &audit)
        .unwrap();
    assert_eq!(
        applied.settlement.status,
        if repair {
            WorkbenchStatus::Working
        } else {
            WorkbenchStatus::Verifying
        }
    );
    assert_eq!(
        applied.settlement.result.disposition,
        if repair {
            CompletionAuditDisposition::RepairRequired
        } else {
            CompletionAuditDisposition::NoIssueFound
        }
    );
    if repair {
        assert_eq!(
            platform
                .memory()
                .repair_problem_head(applied.settlement.result.repair_problem_id.unwrap())
                .unwrap()
                .state,
            RepairProblemState::Open
        );
    }
    drop(platform);
    let mut platform = CumulativePlatform::open(config, T0 + 1_000).unwrap();
    assert_eq!(
        platform
            .apply_generated_directory_sliced_completion_audit(workbench, &audit)
            .unwrap(),
        applied
    );
    let health = platform.verify().unwrap().memory_logical_integrity;
    assert_eq!(health.completion_audit_results, 1);
    assert_eq!(
        health.completion_verifications, 0,
        "an audit verdict is not independent verification"
    );
}
