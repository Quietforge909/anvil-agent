#![cfg(any(target_os = "linux", windows))]

use local_ai_controller::{
    ActionProposal, ActionStatus, Controller, ControllerError, ToolExecutor,
};
use local_ai_core::{
    ActionId, CapabilityGrant, CapabilityName, CapabilitySet, CorrelationId, EgressPolicy,
    GrantBudget, IdempotencyKey, Locality, ProducerIdentity, ResourceId, ResourceScope,
    RetrySafety, SessionId, Sha256Digest, ToolSchemaLimits,
};
use local_ai_research::{AddressResolver, FetchError};
use local_ai_store::{EvidenceStore, Ledger};
use local_ai_tools::{
    ARTIFACT_DOWNLOAD_TOOL, DownloadError, DownloadManager, DownloadProfile, DownloadRequest,
    DownloadToolExecutor, DownloadToolIdentity, DownloadTransport, DownloadTransportRequest,
    DownloadTransportResponse, QualificationState, ToolCatalog, ToolHealth, ToolHealthState,
    ToolName, ToolVersion, download_tool_registration,
};
use std::collections::VecDeque;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::time::Duration;

#[derive(Clone, Copy)]
struct FixedResolver;

impl AddressResolver for FixedResolver {
    fn resolve(
        &self,
        _host: &str,
        port: u16,
        _timeout: Duration,
    ) -> Result<Vec<SocketAddr>, FetchError> {
        Ok(vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            port,
        )])
    }
}

struct FixtureBody {
    bytes: Vec<u8>,
    position: usize,
    fail_at: Option<usize>,
}

impl Read for FixtureBody {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if self.fail_at.is_some_and(|limit| self.position >= limit) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "fixture interruption",
            ));
        }
        let stop = self
            .fail_at
            .map_or(self.bytes.len(), |limit| limit.min(self.bytes.len()));
        if self.position >= stop {
            return Ok(0);
        }
        let count = output.len().min(stop - self.position);
        output[..count].copy_from_slice(&self.bytes[self.position..self.position + count]);
        self.position += count;
        Ok(count)
    }
}

struct FixtureResponse {
    status: u16,
    bytes: Vec<u8>,
    content_range: Option<String>,
    fail_at: Option<usize>,
}

struct QueueTransport(Mutex<VecDeque<FixtureResponse>>);

struct InterruptAfterCompletedEffect<E>(E);

impl<E: ToolExecutor> ToolExecutor for InterruptAfterCompletedEffect<E> {
    type Error = io::Error;

    fn execute(
        &mut self,
        proposal: &ActionProposal,
    ) -> Result<local_ai_controller::ActionObservation, Self::Error> {
        self.0
            .execute(proposal)
            .map_err(|error| io::Error::other(error.to_string()))?;
        Err(io::Error::other(
            "injected controller interruption after completed download effect",
        ))
    }
}

impl DownloadTransport for QueueTransport {
    type Body = FixtureBody;

    fn get(
        &self,
        _request: &DownloadTransportRequest,
    ) -> Result<DownloadTransportResponse<Self::Body>, DownloadError> {
        let response = self
            .0
            .lock()
            .expect("response queue")
            .pop_front()
            .ok_or_else(|| DownloadError::Transport("fixture exhausted".into()))?;
        Ok(DownloadTransportResponse {
            status: response.status,
            content_type: Some("application/octet-stream".into()),
            content_encoding: None,
            content_length: Some(response.bytes.len().to_string()),
            content_range: response.content_range,
            location: None,
            etag: Some("\"stable\"".into()),
            last_modified: None,
            header_bytes: 128,
            body: FixtureBody {
                bytes: response.bytes,
                position: 0,
                fail_at: response.fail_at,
            },
        })
    }

    fn identity(&self) -> &'static str {
        "controller-fixture/v1"
    }
}

fn grant() -> CapabilityGrant {
    CapabilityGrant {
        name: CapabilityName::parse("network.download").expect("capability"),
        scope: ResourceScope::Exact(
            ResourceId::parse("network:download/example.com").expect("resource"),
        ),
        budget: GrantBudget {
            max_calls: Some(2),
            max_bytes: Some(1024),
            expires_at_ms: Some(10_000),
        },
    }
}

fn identity() -> DownloadToolIdentity {
    DownloadToolIdentity {
        version: ToolVersion::parse("1.0.0").expect("version"),
        adapter_revision: "rust-resumable-download-v1".into(),
        adapter_sha256: Sha256Digest::hash(b"download adapter fixture"),
        qualification: QualificationState::Qualified,
        qualification_evidence_sha256: Some(Sha256Digest::hash(b"download qualification")),
        health: ToolHealth {
            state: ToolHealthState::Available,
            checked_at_ms: 100,
            detail: "fixture transport available".into(),
        },
    }
}

#[test]
// Ordinary transport loss settles a visible failure without losing its exact
// resumable quarantine checkpoint or replaying the completed failed action.
#[allow(clippy::too_many_lines)]
fn interrupted_download_settles_failure_and_retains_exact_resume_checkpoint() {
    let root = tempfile::tempdir().expect("download root");
    let state = tempfile::tempdir().expect("state");
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let complete = b"abcdefghij";
    let manager = DownloadManager::open(
        DownloadProfile {
            version: 1,
            quarantine_root: root.path().join("quarantine"),
            allowed_domains: Vec::new(),
            maximum_artifact_bytes: 1024,
            maximum_redirects: 4,
            maximum_header_bytes: 64 * 1024,
            dns_timeout_ms: 1000,
            connect_timeout_ms: 1000,
            response_timeout_ms: 1000,
            body_timeout_ms: 1000,
            total_timeout_ms: 5000,
            checkpoint_interval_bytes: 2,
        },
        FixedResolver,
        QueueTransport(Mutex::new(
            vec![
                FixtureResponse {
                    status: 200,
                    bytes: complete.to_vec(),
                    content_range: None,
                    fail_at: Some(4),
                },
                FixtureResponse {
                    status: 206,
                    bytes: b"efghij".to_vec(),
                    content_range: Some("bytes 4-9/10".into()),
                    fail_at: None,
                },
            ]
            .into(),
        )),
    )
    .expect("download manager");
    let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
    catalog
        .register(download_tool_registration(&identity(), &manager).expect("registration"))
        .expect("register tool");
    let required_grant = grant();
    let input = serde_json::json!({
        "url": "https://example.com/artifact.bin",
        "purpose": "controller resume fixture",
        "max_bytes": 64,
        "expected_bytes": 10,
        "expected_sha256": Sha256Digest::hash(complete),
    });
    let action_id = ActionId::new();
    let search = catalog
        .search(&local_ai_tools::ToolSearchRequest {
            query: "download artifact".into(),
            required_capabilities: vec![required_grant.name.clone()],
            max_results: 5,
        })
        .expect("search");
    let attempt = catalog
        .pin_attempt(
            search.catalog_revision,
            &ToolName::parse(ARTIFACT_DOWNLOAD_TOOL).expect("tool name"),
            action_id,
            &input,
            vec![required_grant.clone()],
            manager.configuration_sha256(),
            manager.isolation_profile_sha256(),
        )
        .expect("pin attempt");
    let proposal = ActionProposal {
        action_id,
        session_id: SessionId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: IdempotencyKey::new(),
        retry_safety: RetrySafety::Idempotent,
        action_kind: ARTIFACT_DOWNLOAD_TOOL.into(),
        required_grant: required_grant.clone(),
        input,
    };
    let mut controller = Controller::new(
        Ledger::open(state.path().join("ledger.db"), 1).expect("ledger"),
        CapabilitySet::new([required_grant]),
        ProducerIdentity {
            adapter: "download-controller-fixture".into(),
            implementation_version: "1".into(),
            locality: Locality::SameProcess,
            egress_policy: EgressPolicy::OwnerAuthorizedSession,
        },
    );
    let mut never_cancelled = || false;
    let mut executor = DownloadToolExecutor::new(
        &manager,
        &evidence,
        &catalog,
        attempt,
        200,
        &mut never_cancelled,
    );
    let failed = controller.run(&proposal, &mut executor, 200).expect("transport failure is a tool result");
    assert_eq!(failed.observation.status, ActionStatus::Failed);
    assert_eq!(failed.observation.output["recoverable"], true);
    assert_eq!(failed.observation.output["completed"], false);
    assert_eq!(failed.observation.output["retained_partial_bytes"], 4);
    evidence.verify(failed.observation.evidence_sha256.unwrap()).expect("retained failure receipt");
    let replayed = controller.run(&proposal, &mut executor, 250).expect("settled failure replay");
    assert!(!replayed.executor_was_called);
    assert_eq!(replayed.observation, failed.observation);
    // The settled failure must not consume the original partial transfer.
    // Exact controller-owned recovery can still use that action/request pair.
    let resumed = manager.download(action_id, &serde_json::from_value::<DownloadRequest>(proposal.input.clone()).unwrap(), 300, &mut ||false).unwrap();
    assert_eq!(resumed.resumed_from_bytes, 4);
    assert_eq!(resumed.sha256, Sha256Digest::hash(complete));
    let cancelled_id=ActionId::new();
    let cancelled_attempt=catalog.pin_attempt(catalog.revision(),&ToolName::parse(ARTIFACT_DOWNLOAD_TOOL).unwrap(),cancelled_id,&proposal.input,vec![proposal.required_grant.clone()],manager.configuration_sha256(),manager.isolation_profile_sha256()).unwrap();
    let cancelled_proposal=ActionProposal{action_id:cancelled_id,..proposal.clone()};
    let mut owner_cancelled=||true;
    let mut cancelled_executor=DownloadToolExecutor::new(&manager,&evidence,&catalog,cancelled_attempt,400,&mut owner_cancelled);
    assert!(matches!(cancelled_executor.execute(&cancelled_proposal),Err(local_ai_tools::DownloadToolExecutorError::RecoverableDownload(DownloadError::Interrupted{..}))),"owner cancellation must retain its control interruption path");

}

#[test]
#[allow(clippy::too_many_lines)]
fn completed_download_recovers_after_controller_interruption_without_network_replay() {
    let root = tempfile::tempdir().expect("download root");
    let state = tempfile::tempdir().expect("state");
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let complete = b"completed durable controller download";
    let manager = DownloadManager::open(
        DownloadProfile {
            version: 1,
            quarantine_root: root.path().join("quarantine"),
            allowed_domains: Vec::new(),
            maximum_artifact_bytes: 1024,
            maximum_redirects: 4,
            maximum_header_bytes: 64 * 1024,
            dns_timeout_ms: 1000,
            connect_timeout_ms: 1000,
            response_timeout_ms: 1000,
            body_timeout_ms: 1000,
            total_timeout_ms: 5000,
            checkpoint_interval_bytes: 2,
        },
        FixedResolver,
        QueueTransport(Mutex::new(
            vec![FixtureResponse {
                status: 200,
                bytes: complete.to_vec(),
                content_range: None,
                fail_at: None,
            }]
            .into(),
        )),
    )
    .expect("download manager");
    let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
    catalog
        .register(download_tool_registration(&identity(), &manager).expect("registration"))
        .expect("register tool");
    let required_grant = grant();
    let input = serde_json::json!({
        "url": "https://example.com/artifact.bin",
        "purpose": "completed controller interruption fixture",
        "max_bytes": 64,
        "expected_bytes": complete.len(),
        "expected_sha256": Sha256Digest::hash(complete),
    });
    let action_id = ActionId::new();
    let attempt = catalog
        .pin_attempt(
            catalog.revision(),
            &ToolName::parse(ARTIFACT_DOWNLOAD_TOOL).expect("tool name"),
            action_id,
            &input,
            vec![required_grant.clone()],
            manager.configuration_sha256(),
            manager.isolation_profile_sha256(),
        )
        .expect("pin attempt");
    let proposal = ActionProposal {
        action_id,
        session_id: SessionId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: IdempotencyKey::new(),
        retry_safety: RetrySafety::Idempotent,
        action_kind: ARTIFACT_DOWNLOAD_TOOL.into(),
        required_grant: required_grant.clone(),
        input,
    };
    let mut controller = Controller::new(
        Ledger::open(state.path().join("ledger.db"), 1).expect("ledger"),
        CapabilitySet::new([required_grant]),
        ProducerIdentity {
            adapter: "download-controller-fixture".into(),
            implementation_version: "1".into(),
            locality: Locality::SameProcess,
            egress_policy: EgressPolicy::OwnerAuthorizedSession,
        },
    );
    let mut never_cancelled = || false;
    {
        let executor = DownloadToolExecutor::new(
            &manager,
            &evidence,
            &catalog,
            attempt.clone(),
            200,
            &mut never_cancelled,
        );
        let mut interrupted = InterruptAfterCompletedEffect(executor);
        assert!(matches!(
            controller.run(&proposal, &mut interrupted, 200),
            Err(ControllerError::Executor(_))
        ));
    }
    assert!(matches!(
        controller.run(
            &proposal,
            &mut DownloadToolExecutor::new(
                &manager,
                &evidence,
                &catalog,
                attempt.clone(),
                250,
                &mut never_cancelled,
            ),
            250,
        ),
        Err(ControllerError::RecoveryRequired { .. })
    ));
    controller
        .recover_idempotent_action(action_id)
        .expect("explicit completed-effect recovery");
    let settled = controller
        .run(
            &proposal,
            &mut DownloadToolExecutor::new(
                &manager,
                &evidence,
                &catalog,
                attempt.clone(),
                300,
                &mut never_cancelled,
            ),
            300,
        )
        .expect("recover completed download");
    assert!(settled.executor_was_called);
    assert_eq!(settled.observation.status, ActionStatus::Passed);
    assert_eq!(settled.observation.output["retrieved_at_ms"], 200);
    evidence
        .verify(
            settled
                .observation
                .evidence_sha256
                .expect("completed download evidence"),
        )
        .expect("verify completed download evidence");

    let replayed = controller
        .run(
            &proposal,
            &mut DownloadToolExecutor::new(
                &manager,
                &evidence,
                &catalog,
                attempt,
                400,
                &mut never_cancelled,
            ),
            400,
        )
        .expect("settled replay");
    assert!(!replayed.executor_was_called);
    assert_eq!(replayed.observation, settled.observation);
}

#[test]
fn unknown_download_constraints_are_omitted_not_nullable_in_model_contract() {
    let root = tempfile::tempdir().expect("download root");
    let manager = DownloadManager::open(
        DownloadProfile {
            version: 1,
            quarantine_root: root.path().join("quarantine"),
            allowed_domains: Vec::new(),
            maximum_artifact_bytes: 1024,
            maximum_redirects: 4,
            maximum_header_bytes: 64 * 1024,
            dns_timeout_ms: 1000,
            connect_timeout_ms: 1000,
            response_timeout_ms: 1000,
            body_timeout_ms: 1000,
            total_timeout_ms: 5000,
            checkpoint_interval_bytes: 2,
        },
        FixedResolver,
        QueueTransport(Mutex::new(VecDeque::new())),
    )
    .expect("download manager");
    let registration = download_tool_registration(&identity(), &manager).expect("registration");
    let validator = local_ai_core::ToolSchemaValidator::compile(
        &registration.input_schema,
        ToolSchemaLimits::default(),
    )
    .expect("validator");
    let omitted = serde_json::json!({
        "url": "https://example.com/artifact.bin",
        "purpose": "optional constraint contract",
        "max_bytes": 64
    });

    validator.validate(&omitted).expect("omitted constraints");
    let decoded: DownloadRequest = serde_json::from_value(omitted).expect("request");
    assert_eq!(decoded.expected_bytes, None);
    assert_eq!(decoded.expected_sha256, None);
    for invalid in [
        serde_json::json!({
            "url": "https://example.com/artifact.bin",
            "purpose": "optional constraint contract",
            "max_bytes": 64,
            "expected_bytes": null
        }),
        serde_json::json!({
            "url": "https://example.com/artifact.bin",
            "purpose": "optional constraint contract",
            "max_bytes": 64,
            "expected_sha256": null
        }),
        serde_json::json!({
            "url": "https://example.com/artifact.bin",
            "purpose": "optional constraint contract",
            "max_bytes": 64,
            "expected_sha256": "null"
        }),
    ] {
        assert!(validator.validate(&invalid).is_err());
    }
}

