//! Correct a server-rejected tool format without accepting a partial call or
//! replaying inference. The failed turn stays failed; its successor is fresh.
use super::*;
use serde_json::json;

pub(super) fn feedback(
    evidence: &EvidenceStore,
    terminal: &ModelTurnTerminalResult,
) -> Result<Option<String>, CumulativePlatformError> {
    if terminal.outcome != ModelTurnOutcome::Failed
        || terminal.runtime_disposition != local_ai_memory::ModelRuntimeDisposition::Reusable
        || terminal.response_evidence_sha256.is_some()
    {
        return Ok(None);
    }
    let Some(sha) = terminal.failure_evidence_sha256 else {
        return Ok(None);
    };
    let failure: Value = read_evidence_json(evidence, sha)?;
    if !matches!(failure["schema"].as_str(), Some("local-ai.resident-model-failure.v1" | "local-ai.attached-model-failure.v1"))
        || failure["execution_id"] != json!(terminal.execution_id)
        || failure["recoverable_tool_format"] != true
    {
        return Ok(None);
    }
    Ok(Some("Tool action was rejected before execution: the inference server could not parse the generated tool-call format. This runtime accepts exactly one tool call per response. Do not batch or send parallel calls; send one call and wait for its result. Use the supplied schema's exact field names and types. No tool ran and no partial arguments were accepted. Do not repeat previously completed actions.".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_exact_failed_clean_format_rejections_offer_correction() {
        let temp = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(temp.path()).unwrap();
        let execution_id = JobId::new();
        let failure = put_evidence_json(
            &evidence,
            &json!({"schema":"local-ai.resident-model-failure.v1",
            "execution_id":execution_id,"recoverable_tool_format":true}),
        )
        .unwrap();
        let mut terminal = ModelTurnTerminalResult {
            execution_id,
            turn_id: ModelTurnId::new(),
            request_id: MessageId::new(),
            outcome: ModelTurnOutcome::Failed,
            response_evidence_sha256: None,
            failure_evidence_sha256: Some(failure.sha256),
            cleanup_evidence_sha256: failure.sha256,
            hosted_usage_evidence_sha256: None,
            runtime_disposition: local_ai_memory::ModelRuntimeDisposition::Reusable,
            completed_at_ms: 1,
            integrity_sha256: Sha256Digest::hash(b"fixture"),
        };
        let correction = feedback(&evidence, &terminal).unwrap().unwrap();
        assert!(correction.contains("No tool ran"));
        assert!(correction.contains("exactly one tool call per response"));
        assert!(correction.contains("wait for its result"));
        assert!(correction.len() <= 512);
        let valid = terminal.clone();
        for outcome in [
            ModelTurnOutcome::Completed,
            ModelTurnOutcome::Quarantined,
            ModelTurnOutcome::Cancelled,
            ModelTurnOutcome::TimedOut,
        ] {
            terminal.outcome = outcome;
            assert!(feedback(&evidence, &terminal).unwrap().is_none());
        }
        terminal = valid.clone();
        terminal.runtime_disposition = local_ai_memory::ModelRuntimeDisposition::Quarantined;
        assert!(feedback(&evidence, &terminal).unwrap().is_none());
        terminal = valid.clone();
        terminal.response_evidence_sha256 = Some(failure.sha256);
        assert!(feedback(&evidence, &terminal).unwrap().is_none());
        terminal = valid.clone();
        terminal.execution_id = JobId::new();
        assert!(feedback(&evidence, &terminal).unwrap().is_none());
        terminal = valid;
        terminal.failure_evidence_sha256 = Some(
            put_evidence_json(
                &evidence,
                &json!({
            "schema":"local-ai.resident-model-failure.v1","execution_id":execution_id,
            "diagnostic":"unknown socket EOF"}),
            )
            .unwrap()
            .sha256,
        );
        assert!(feedback(&evidence, &terminal).unwrap().is_none());
    }
    #[test]
    fn attached_format_feedback_requires_clean_exact_failure_not_unknown_or_uncertain_cleanup() {
        let temp=tempfile::tempdir().unwrap();
        let evidence=EvidenceStore::open(temp.path()).unwrap();
        let execution_id=JobId::new();
        let mut terminal=ModelTurnTerminalResult {
            execution_id,turn_id:ModelTurnId::new(),request_id:MessageId::new(),
            outcome:ModelTurnOutcome::Failed,response_evidence_sha256:None,
            failure_evidence_sha256:None,cleanup_evidence_sha256:Sha256Digest::hash(b"fixture"),
            hosted_usage_evidence_sha256:None,runtime_disposition:local_ai_memory::ModelRuntimeDisposition::Reusable,
            completed_at_ms:1,integrity_sha256:Sha256Digest::hash(b"fixture"),
        };
        let exact=json!({"schema":"local-ai.attached-model-failure.v1","execution_id":execution_id,
            "recoverable_tool_format":true});
        terminal.failure_evidence_sha256=Some(put_evidence_json(&evidence,&exact).unwrap().sha256);
        assert!(feedback(&evidence,&terminal).unwrap().is_some());
        for detail in [json!({"disposition":"dispatched_outcome_unknown","original_request_replayed":false}),
            json!({"connector_failure":{"cleanup_error":"actual cleanup uncertain"}})] {
            let mut failure=detail;
            failure["schema"]=json!("local-ai.attached-model-failure.v1");
            failure["execution_id"]=json!(execution_id);
            // The attached error classifier never marks either as a clean format rejection.
            failure["recoverable_tool_format"]=json!(false);
            terminal.failure_evidence_sha256=Some(put_evidence_json(&evidence,&failure).unwrap().sha256);
            assert!(feedback(&evidence,&terminal).unwrap().is_none());
        }
        let mut unknown=exact;unknown["schema"]=json!("unrecognized.failure.v1");
        terminal.failure_evidence_sha256=Some(put_evidence_json(&evidence,&unknown).unwrap().sha256);
        assert!(feedback(&evidence,&terminal).unwrap().is_none());
    }

}
