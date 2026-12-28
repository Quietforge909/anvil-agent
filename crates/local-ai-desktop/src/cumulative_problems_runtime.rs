//! Support-service dispatch for the owner's file-linked problem ledger.

use super::*;
use crate::cumulative_problems::{self, ProblemRequest};

impl CumulativeDirectoryToolControl<'_> {
    pub(super) fn platform_file_facts_item(
        &self,
        observed_at_ms: i64,
    ) -> Result<Option<ContextItem>, CumulativePlatformError> {
        let active = self.memory.active_goal_plan(self.initial_binding.task_id)?;
        let source_message = self.memory.message(active.goal.source_message_id)?;
        let scope = ContextScope {
            owner_id: active.goal.owner_id,
            profile_id: active.goal.profile_id,
            project_id: active.goal.project_id,
            conversation_id: Some(active.goal.conversation_id),
        };
        let previous = match self.memory.current_compaction(
            &scope,
            source_message.conversation_id,
            source_message.branch_id,
        ) {
            Ok(previous) => Some(previous),
            Err(local_ai_memory::MemoryStoreError::NotFound) => None,
            Err(error) => return Err(error.into()),
        };
        let mut facts = crate::cumulative_context_facts::facts_for_prefix(
            self.memory,
            self.evidence,
            source_message.conversation_id,
            source_message.branch_id,
            previous.as_ref(),
            &[],
        )?;
        let mut after = previous.as_ref().map(|previous| previous.through_seq);
        loop {
            let page = self.memory.visible_message_page(
                source_message.conversation_id,
                source_message.branch_id,
                after,
                500,
            )?;
            let messages = page
                .messages
                .into_iter()
                .take_while(|message| message.occurred_at_ms <= observed_at_ms)
                .collect::<Vec<_>>();
            let Some(last) = messages.last() else {
                break;
            };
            after = Some(last.seq);
            let count = messages.len();
            crate::cumulative_context_facts::accumulate(
                &mut facts,
                self.memory,
                self.evidence,
                &messages,
            )?;
            if count < 500 {
                break;
            }
        }
        if facts.files.is_empty() {
            return Ok(None);
        }
        // Rolling mode needs the exact observed paths and delivery coverage,
        // without reopening/hashing prior files on every turn. Unknown current
        // freshness is explicit; this record never authorizes a read or patch.
        let source = if self.cpu_workers.uses_rolling_context() {
            None
        } else {
            Some(NativeProjectSource::open(
                &self.execution_workspace_root,
                ProjectIndexLimits::default(),
            )?)
        };
        let retained = put_evidence_json(self.evidence, &facts)?;
        Ok(Some(
            ContextItem::new(
                "platform-file-facts",
                ContextItemClass::CurrentEvidence,
                serde_json::to_string(&crate::cumulative_context_facts::compact_view(
                    &facts,
                    source.as_ref(),
                ))?,
                vec![format!("platform-file-facts:{}", retained.sha256)],
            )
            .with_semantic_key("workspace.file_operation_facts")
            .with_representation(ContextRepresentation::Summary)
            .with_priority(940),
        ))
    }

    pub(super) fn execute_problems_call(
        &mut self,
        call: &ToolCallProposal,
        model_turn_id: Option<ModelTurnId>,
        occurred_at_ms: i64,
    ) -> Result<Value, CumulativePlatformError> {
        let request = match cumulative_problems::parse(&call.arguments) {
            Ok(request) => request,
            Err(detail) => {
                return Ok(serde_json::json!({"status":"failed","recoverable":true,
                "error_code":"invalid_problem_request","message":detail}));
            }
        };
        match request {
            ProblemRequest::List {
                include_fixed,
                after,
            } => {
                let problems = self
                    .memory
                    .implementation_problems(self.initial_binding.task_id, self.evidence)?;
                let counts = cumulative_problems::counts(&problems);
                let mut matching = problems
                    .iter()
                    .filter(|problem| include_fixed || !problem.head.is_terminal());
                if let Some(after) = after
                    && !matching
                        .by_ref()
                        .any(|problem| problem.issue.issue_id == after)
                {
                    return Ok(
                        serde_json::json!({"status":"failed","recoverable":true,"error_code":"problem_cursor_not_found"}),
                    );
                }
                let page = matching.by_ref().take(20).collect::<Vec<_>>();
                let more = matching.next().is_some();
                Ok(serde_json::json!({"status":"passed","counts":counts,
                    "problems":page.iter().map(|problem| self.problem_view(problem)).collect::<Result<Vec<_>,_>>()?,
                    "next_after":if more { page.last().map(|problem| problem.issue.issue_id) } else { None },
                    "instruction":"Report only observed implementation defects. Continue normal work without reporting when no defect was found."}))
            }
            ProblemRequest::Report { path, problem } => {
                self.report_problem(call, model_turn_id, &path, &problem, occurred_at_ms)
            }
            ProblemRequest::Resolve { problem_id, note } => {
                self.resolve_problem(call, problem_id, &note, occurred_at_ms)
            }
        }
    }

    fn report_problem(
        &mut self,
        call: &ToolCallProposal,
        model_turn_id: Option<ModelTurnId>,
        path: &str,
        problem: &str,
        occurred_at_ms: i64,
    ) -> Result<Value, CumulativePlatformError> {
        if ProjectPath::parse(path).is_err() || !bounded_problem_line(problem) {
            return Ok(
                serde_json::json!({"status":"failed","recoverable":true,"error_code":"invalid_problem_report",
                "instruction":"Use a relative project file path and a single-line problem of at most 512 bytes."}),
            );
        }
        let evidence = put_evidence_json(
            self.evidence,
            &serde_json::json!({
                "kind":"file_problem_report_v1","call":call,"model_turn_id":model_turn_id,
                "workspace_revision":self.execution_workspace_revision,
                "workspace_state_sha256":self.execution_workspace_state_sha256,
            }),
        )?;
        let receipt = self.memory.record_stage_issue(
            &StageIssueDraft {
                issue_id: StageIssueId::new(),
                fingerprint_sha256: digest_json(&serde_json::json!({"kind":"file_problem_v1",
                "task_id":self.initial_binding.task_id,"path":path,"problem":problem}))?,
                task_id: self.initial_binding.task_id,
                plan_id: self.initial_binding.plan_id,
                plan_revision: self.initial_binding.plan_revision,
                plan_integrity_sha256: self.initial_binding.plan_integrity_sha256,
                node_id: self.initial_binding.node_id,
                node_attempt_count: self.initial_binding.node_attempt_count,
                workspace_revision: self.execution_workspace_revision.clone(),
                workspace_state_sha256: self.execution_workspace_state_sha256,
                source_kind: StageIssueSourceKind::ImplementationFinding,
                action_attempt_id: None,
                model_turn_id,
                call_id: Some(call.call_id),
                tool: call.name.clone(),
                error_code: None,
                summary: problem.into(),
                file_path: Some(path.into()),
                initial_evidence_sha256: evidence.sha256,
                occurred_at_ms,
            },
            self.evidence,
        )?;
        Ok(
            serde_json::json!({"status":"settled","created":receipt.created,
            "problem":cumulative_problems::view(&receipt.snapshot),
            "instruction":"Recorded open. Continue the work; resolve explicitly after checking the repair."}),
        )
    }

    fn resolve_problem(
        &mut self,
        call: &ToolCallProposal,
        problem_id: StageIssueId,
        note: &str,
        occurred_at_ms: i64,
    ) -> Result<Value, CumulativePlatformError> {
        if !problem_id.is_v7() || !bounded_problem_line(note) {
            return Ok(
                serde_json::json!({"status":"failed","recoverable":true,"error_code":"invalid_problem_resolution"}),
            );
        }
        let problems = self
            .memory
            .implementation_problems(self.initial_binding.task_id, self.evidence)?;
        let Some(snapshot) = problems
            .into_iter()
            .find(|problem| problem.issue.issue_id == problem_id)
        else {
            return Ok(
                serde_json::json!({"status":"failed","recoverable":true,"error_code":"problem_not_found"}),
            );
        };
        if snapshot.head.is_terminal() {
            return Ok(
                serde_json::json!({"status":"passed","problem":self.problem_view(&snapshot)?,"already_closed":true}),
            );
        }
        let retained = put_evidence_json(
            self.evidence,
            &serde_json::json!({
                "kind":"file_problem_resolution_v1","call":call,"prior_head":snapshot.head,
                "basis":"model_report; not independent verification",
            }),
        )?;
        let active = self.memory.active_goal_plan(self.initial_binding.task_id)?;
        let make_transition = |expected_event_count, phase| StageIssueTransition {
            expected_event_count,
            phase,
            verification: StageIssueVerification::True,
            classification: StageIssueClassification::Implementation,
            effect: StageIssueEffect::None,
            plan_id: active.plan.plan_id,
            plan_revision: active.plan.revision,
            plan_integrity_sha256: active.plan.integrity_sha256,
            workspace_revision: self.execution_workspace_revision.clone(),
            workspace_state_sha256: self.execution_workspace_state_sha256,
            evidence_sha256: retained.sha256,
            note: note.into(),
            occurred_at_ms,
        };
        let mut transitions = Vec::new();
        if snapshot.head.phase == StageIssuePhase::Recorded {
            transitions.push(make_transition(
                snapshot.head.event_count,
                StageIssuePhase::AiVerified,
            ));
        }
        transitions.push(make_transition(
            snapshot.head.event_count
                + u64::try_from(transitions.len()).expect("at most one assessment"),
            StageIssuePhase::FullyFixed,
        ));
        let resolved =
            self.memory
                .transition_stage_issue_batch(problem_id, &transitions, self.evidence)?;
        Ok(
            serde_json::json!({"status":"settled","problem":cumulative_problems::view(&resolved),"resolution_note":note}),
        )
    }

    fn problem_view(&self, problem: &StageIssueSnapshot) -> Result<Value, CumulativePlatformError> {
        let mut view = cumulative_problems::view(problem);
        if problem.head.is_terminal() {
            let retained: Value =
                read_evidence_json(self.evidence, problem.head.last_evidence_sha256)?;
            if retained["kind"] == "file_problem_resolution_v1" {
                view["resolution_note"] = retained["call"]["arguments"]["note"].clone();
            }
        }
        Ok(view)
    }
}

fn bounded_problem_line(text: &str) -> bool {
    !text.is_empty()
        && text.trim() == text
        && text.len() <= 512
        && !text.chars().any(char::is_control)
}
