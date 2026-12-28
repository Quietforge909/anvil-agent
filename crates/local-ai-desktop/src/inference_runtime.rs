//! Explicit inference attachment policy; execution-host tools remain OS-native.
#[cfg(any(
    windows,
    all(target_os = "linux", feature = "native-attached-inference")
))]
pub use local_ai_model::{
    LlamaCppAttachedError as CumulativeInferenceError,
    LlamaCppAttachedRuntime as CumulativeInferenceRuntime,
};
#[cfg(all(target_os = "linux", not(feature = "native-attached-inference")))]
pub use local_ai_model::{
    LlamaCppResidentError as CumulativeInferenceError,
    LlamaCppResidentRuntime as CumulativeInferenceRuntime,
};
/// Build-selected attachment ownership, independent of native tool OS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InferenceRuntimeKind {
    OwnedResident,
    AttachedConnector,
}
pub const fn inference_runtime_kind() -> InferenceRuntimeKind {
    #[cfg(all(target_os = "linux", not(feature = "native-attached-inference")))]
    {
        InferenceRuntimeKind::OwnedResident
    }
    #[cfg(any(
        windows,
        all(target_os = "linux", feature = "native-attached-inference")
    ))]
    {
        InferenceRuntimeKind::AttachedConnector
    }
}

/// Lost connector output is a failed desktop execution, not a remote-process
/// verdict. The original inference identity stays available for reconciliation.
pub(crate) struct AttachedUnknownResult {
    pub failure: serde_json::Value,
    pub cleanup: serde_json::Value,
    pub outcome: local_ai_memory::ModelTurnOutcome,
    pub runtime_disposition: local_ai_memory::ModelRuntimeDisposition,
}
pub(crate) fn detach_unknown_result(
    adapter: &mut local_ai_model::LlamaCppAttachedRuntime,
    execution_id: local_ai_core::JobId,
    request_id: local_ai_core::MessageId,
) -> AttachedUnknownResult {
    let detach = adapter.detach();
    AttachedUnknownResult {
        failure: serde_json::json!({
            "schema":"local-ai.attached-model-failure.v1",
            "execution_id":execution_id,"request_id":request_id,
            "disposition":"dispatched_outcome_unknown","original_request_replayed":false,
            "diagnostic":"Desktop lost the connector result after durable dispatch; the original request was not repeated.",
            "remote_process_stopped":false,"remote_process_state_observed":false,
        }),
        cleanup: serde_json::json!({
            "schema":"local-ai.attached-model-cleanup.v1",
            "execution_id":execution_id,"request_id":request_id,"request_outcome":"unknown",
            "session_released":null,"desktop_adapter_detached":!adapter.is_admitting_inference(),
            "remote_process_stopped":false,"remote_slot_cleanup_requested":false,
            "shutdown_requested":false,"connector_reconciliation_required":true,"detach":detach,
        }),
        outcome: local_ai_memory::ModelTurnOutcome::Failed,
        // This describes only the detached desktop adapter; remote state is unknown.
        runtime_disposition: local_ai_memory::ModelRuntimeDisposition::StoppedCleanly,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use local_ai_core::{
        EgressPolicy, InferenceMode, JobId, Locality, MessageId, ModelIdentity, Sha256Digest,
    };
    use local_ai_model::{
        LlamaCppAttachedBinding, LlamaCppAttachedRuntime, LlamaCppReasoningBudgetSupport,
        LlamaCppReasoningFormat, LlamaCppReasoningSupport, LlamaCppServerProfile,
        LlamaCppToolChoice, LlamaCppWireProtocol, ToolSchemaLimits, UnixSseLimits,
    };
    use local_ai_store::EvidenceStore;
    use std::{collections::BTreeMap, io::ErrorKind, net::TcpListener, path::Path, time::Duration};
    pub(crate) fn profile(root: &Path) -> LlamaCppServerProfile {
        LlamaCppServerProfile {
            wire_protocol: LlamaCppWireProtocol::LlamaCpp,
            bearer_token_file: None,
            identity: ModelIdentity {
                model: "fixture/native".into(),
                model_revision: "fixture".into(),
                artifact_sha256: Sha256Digest::hash(b"fixture-model"),
                quantization: "Q4_K_M".into(),
                runtime: "llama.cpp".into(),
                runtime_revision: "fixture-runtime".into(),
                hardware_profile: "fixture-host".into(),
                inference_mode: InferenceMode::Resident,
                locality: Locality::SameMachine,
                egress_policy: EgressPolicy::Offline,
                multimodal_enabled: false,
            },
            socket_path: root.join("legacy-inference.sock"),
            model_alias: "fixture-model".into(),
            expected_system_fingerprint: "fixture-runtime".into(),
            context_size: 4096,
            request_timeout: Duration::from_secs(2),
            control_timeout: Duration::from_secs(1),
            cancellation_settle_timeout: Duration::from_secs(1),
            poll_interval: Duration::from_millis(10),
            transport_limits: UnixSseLimits::default(),
            tool_schema_limits: ToolSchemaLimits::default(),
            max_output_bytes: 1024 * 1024,
            max_reasoning_bytes: 1024 * 1024,
            max_tool_calls: 1,
            tools_enabled: false,
            tool_choice: LlamaCppToolChoice::Auto,
            parallel_tool_calls: false,
            reasoning_support: LlamaCppReasoningSupport::Disabled,
            reasoning_budget_support: LlamaCppReasoningBudgetSupport::Disabled,
            reasoning_format: LlamaCppReasoningFormat::None,
            chat_template_boolean_options: BTreeMap::new(),
        }
    }

    #[test]
    fn canonical_runtime_kind_tracks_ownership_not_native_tool_os() {
        #[cfg(all(target_os = "linux", not(feature = "native-attached-inference")))]
        assert_eq!(
            inference_runtime_kind(),
            InferenceRuntimeKind::OwnedResident
        );
        #[cfg(any(
            windows,
            all(target_os = "linux", feature = "native-attached-inference")
        ))]
        assert_eq!(
            inference_runtime_kind(),
            InferenceRuntimeKind::AttachedConnector
        );
    }
    #[test]
    fn actual_attached_lost_result_detaches_without_network_replay_or_remote_kill_claim() {
        let temp = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(temp.path().join("evidence")).unwrap();
        let profile = profile(temp.path());
        let ready = evidence
            .put_bytes(br#"{"synthetic_readiness":true}"#)
            .unwrap();
        let diagnostics = evidence
            .put_bytes(br#"{"synthetic_remote_diagnostics":true}"#)
            .unwrap();
        let binding = LlamaCppAttachedBinding {
            version: 1,
            identity: profile.identity.clone(),
            context_size: profile.context_size,
            system_fingerprint: profile.expected_system_fingerprint.clone(),
            runtime_generation: "fixture-generation".into(),
            readiness_evidence_sha256: ready.sha256,
            runtime_evidence_sha256: diagnostics.sha256,
            inference_host_process_id: None,
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut attached = LlamaCppAttachedRuntime::attach(
            profile,
            listener.local_addr().unwrap(),
            &evidence,
            binding.clone(),
        )
        .unwrap();
        assert!(attached.is_admitting_inference());
        let request = MessageId::new();
        let execution = JobId::new();
        let result = detach_unknown_result(&mut attached, execution, request);
        assert!(!attached.is_admitting_inference());
        assert_eq!(result.outcome, local_ai_memory::ModelTurnOutcome::Failed);
        assert_eq!(
            result.runtime_disposition,
            local_ai_memory::ModelRuntimeDisposition::StoppedCleanly
        );
        assert_eq!(result.failure["request_id"], serde_json::json!(request));
        assert_eq!(result.failure["execution_id"], serde_json::json!(execution));
        assert_eq!(result.failure["original_request_replayed"], false);
        assert_eq!(result.cleanup["desktop_adapter_detached"], true);
        assert_eq!(result.cleanup["remote_process_stopped"], false);
        assert_eq!(result.cleanup["shutdown_requested"], false);
        assert!(result.cleanup["session_released"].is_null());
        assert_eq!(
            result.cleanup["detach"]["binding"],
            serde_json::to_value(binding).unwrap()
        );
        assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
        assert!(attached.detach().is_none());
        let proof = evidence
            .put_bytes(&serde_json::to_vec(&result.cleanup).unwrap())
            .unwrap();
        evidence.verify(proof.sha256).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(
                &evidence
                    .read_verified(proof.sha256, proof.bytes, 1024 * 1024)
                    .unwrap()
            )
            .unwrap(),
            result.cleanup
        );
    }
    #[test]
    fn cleanup_uncertainty_is_never_classified_as_clean_tool_format_rejection() {
        let error = local_ai_model::LlamaCppAttachedError::CleanupUncertain(Box::new(
            local_ai_model::LlamaCppAttachedFailure {
                request_id: MessageId::new(),
                runtime_generation: "fixture".into(),
                inference_error: "peg-native tool format rejection".into(),
                cleanup_error: "slot cleanup unknown".into(),
                remote_process_stopped: false,
                original_request_replayed: false,
            },
        ));
        assert!(!error.is_tool_format_rejection());
    }
}
