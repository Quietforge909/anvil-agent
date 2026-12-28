//! Output-limited file recovery retains the canonical arguments inside its
//! recovery proof. A logical arguments hash is not necessarily a separate blob.
use super::*;
impl NativeActivityStore {
    pub(super) fn observation_arguments(
        &self,
        record: &Record,
        proof: &ObservationProof,
    ) -> Result<Value> {
        match std::fs::symlink_metadata(self.evidence.object_path(proof.arguments_sha256)) {
            Ok(_) => return self.read_json(proof.arguments_sha256),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let recovery = if let Some(sha) = proof.arguments_recovery_sha256 {
            sha
        } else {
            // Older activity caches lack the recovery link. Resolve it through
            // the existing immutable integrity-checked Core attempt, read-only.
            let memory = local_ai_memory::ReadOnlyMemoryView::open(
                &self.root.join("core/memory.db"),
                Duration::from_millis(500),
            )?;
            let attempt = memory.action_attempt(proof.attempt_id)?;
            let origin = attempt
                .model_origin
                .ok_or("Missing retained activity model origin")?;
            if attempt.integrity_sha256 != proof.attempt_sha256
                || attempt.controller_action_id != proof.action_id
                || attempt.arguments_sha256 != proof.arguments_sha256
                || attempt.task_id != record.scope.task_id
                || attempt.tool_name != proof.tool_name
                || Some(origin.call_id) != record.call_id
                || Some(origin.model_turn_id) != record.model_turn_id
                || origin.controller_binding_evidence_sha256.is_some()
            {
                return Err("Retained activity recovery attempt binding changed".into());
            }
            origin
                .output_limited_recovery_evidence_sha256
                .ok_or("Activity argument blob is missing and has no output-limit recovery proof")?
        };
        let retained = self.read_json(recovery)?;
        let call: ToolCallProposal = serde_json::from_value(retained["recovered_call"].clone())?;
        if retained["version"] != 1
            || !matches!(
                retained["kind"].as_str(),
                Some("output_limited_file_write_recovery" | "output_limited_draft_append_recovery")
            )
            || retained["model_turn_id"]
                != json!(
                    record
                        .model_turn_id
                        .ok_or("Recovery activity model turn missing")?
                )
            || retained["call_id"] != json!(record.call_id.ok_or("Recovery activity call missing")?)
            || Some(call.call_id) != record.call_id
            || call.name != proof.tool_name
            || record.tool != proof.tool_name
            || crate::platform::canonical_json_sha256(&call.arguments)? != proof.arguments_sha256
        {
            return Err("Retained recovered activity arguments do not match their exact call and canonical hash".into());
        }
        Ok(call.arguments)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recovered_write_without_separate_argument_blob_keeps_activity_and_file_history_readable() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("chat");
        local_ai_host::private_fs::create_directory(&root).unwrap();
        let evidence = EvidenceStore::open(temp.path().join("evidence")).unwrap();
        let scope = ActivityScope {
            host_id: "host".into(),
            agent_id: "W2".into(),
            conversation_id: ConversationId::new(),
            session_id: SessionId::new(),
            task_id: TaskId::new(),
            workbench_id: WorkbenchId::new(),
        };
        let store = NativeActivityStore::open(&root, scope, &evidence).unwrap();
        let turn = ModelTurnId::new();
        let call = ToolCallProposal {
            call_id: MessageId::new(),
            name: "file.write".into(),
            arguments: json!({"operation":"stage","files":[{"path":"pilot.py","text":"print('ready')\n"}]}),
        };
        let args = crate::platform::canonical_json_sha256(&call.arguments).unwrap();
        assert!(!evidence.object_path(args).exists());
        let recovery = json!({"version":1,"kind":"output_limited_file_write_recovery","model_turn_id":turn,"call_id":call.call_id,"source_arguments_sha256":Sha256Digest::hash(b"incomplete original provider arguments"),"source_arguments_bytes":100,"recovered_call":call});
        let recovery_sha = evidence
            .put_bytes(&serde_json::to_vec(&recovery).unwrap())
            .unwrap()
            .sha256;
        let action = ActionId::new();
        let observation = ActionObservation {
            action_id: action,
            status: local_ai_controller::ActionStatus::Passed,
            summary: "Actual retained partial-write receipt shape".into(),
            output: json!({"complete":false,"workspace_mutated":false,"writes":[{"path":"pilot.py","state":"staged"}],"errors":[]}),
            evidence_sha256: None,
        };
        let observation_sha = evidence
            .put_bytes(&serde_json::to_vec(&observation).unwrap())
            .unwrap()
            .sha256;
        let proof = ObservationProof {
            sha256: observation_sha,
            action_id: action,
            attempt_id: ActionAttemptId::new(),
            attempt_sha256: Sha256Digest::hash(b"synthetic immutable attempt"),
            head_sha256: Sha256Digest::hash(b"synthetic head"),
            arguments_sha256: args,
            arguments_recovery_sha256: Some(recovery_sha),
            tool_name: "file.write".into(),
        };
        let ordinal = store
            .upsert(
                &format!("call:{}", call.call_id),
                "file.write",
                "tool",
                Some(call.call_id),
                Some(turn),
                10,
                |record| {
                    record.sources.observation = Some(proof.clone());
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(store.history(None, 30).unwrap().events[0].status, "passed");
        assert_eq!(
            store
                .generated_file_history(None, 100)
                .unwrap()
                .unwrap()
                .events
                .len(),
            1
        );
        let record = store.record(ordinal).unwrap();
        assert_eq!(
            store.observation_arguments(&record, &proof).unwrap(),
            call.arguments
        );
        let mut wrong = proof.clone();
        wrong.arguments_sha256 = Sha256Digest::hash(b"other canonical arguments");
        assert!(store.observation_arguments(&record, &wrong).is_err());
        let mut legacy = proof.clone();
        legacy.arguments_recovery_sha256 = None;
        assert!(store.observation_arguments(&record, &legacy).is_err());
        assert!(
            !root.join("core/memory.db").exists(),
            "A history read must never initialize or repair Core"
        );
        std::fs::write(
            evidence.object_path(recovery_sha),
            b"corrupt retained recovery proof",
        )
        .unwrap();
        assert!(store.history(None, 30).is_err());
        assert!(store.generated_file_history(None, 100).is_err());
    }
}
