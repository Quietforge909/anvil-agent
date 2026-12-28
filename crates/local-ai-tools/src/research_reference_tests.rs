//! Focused production registered-executor/reference binding regressions. No model inference.
use super::*;
use local_ai_core::{
    ActionId, CapabilityGrant, CapabilityName, CorrelationId, GrantBudget, IdempotencyKey,
    ResourceId, ResourceScope, RetrySafety, SessionId,
};
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
struct DirectSearch<'a> {
    evidence: &'a EvidenceStore,
    calls: AtomicUsize,
}
impl ResearchToolService for DirectSearch<'_> {
    fn research_web(
        &self,
        _: &ResearchSessionCapability,
        _: ResearchWebRequest,
        _: u64,
    ) -> Result<ResearchWebReport, ResearchServiceError> {
        panic!("no model/nested research in direct binding component test")
    }
    fn direct_web(
        &self,
        cap: &ResearchSessionCapability,
        request: DirectWebRequest,
        now: u64,
    ) -> Result<DirectWebReport, ResearchServiceError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let DirectWebRequest::SearchWeb {
            query,
            preferred_domains,
            limit,
            category,
            time_range,
        } = request
        else {
            panic!("search fixture only")
        };
        let q = local_ai_research::SearchQuery {
            query,
            preferred_domains,
            max_results: limit,
            purpose: local_ai_research::SearchPurpose::Direct,
            category,
            time_range,
        };
        let proof = self
            .evidence
            .put_bytes(&serde_json::to_vec(&q).unwrap())
            .unwrap();
        Ok(DirectWebReport::SearchWeb {
            session_id: cap.session_id.clone(),
            query: q,
            retrieved_at_unix_ms: now,
            candidates: vec![],
            diagnostics: vec![],
            search_evidence_sha256: proof.sha256,
        })
    }
}
fn presentation() -> Arc<local_ai_core::tool_presentation::ToolPresentationSettings> {
    Arc::new(local_ai_core::tool_presentation::ToolPresentationSettings::from_behavior_manifest(
  br#"{"id":"explicit-research-reference-component","environment":{"LOCAL_AI_SHORT_REFERENCES":"research-sources"}}"#,
  local_ai_core::tool_presentation::SchemaMode::Current).unwrap())
}
fn invoke(
    evidence: &EvidenceStore,
    service: &DirectSearch<'_>,
    session: SessionId,
    binding: local_ai_research::DocumentReferenceBinding,
    input: Value,
) -> ActionObservation {
    let capability = ResearchSessionCapability {
        session_id: session.to_string(),
        public_read_enabled: true,
        expires_at_unix_ms: 1000,
    };
    let grant = CapabilityGrant {
        name: CapabilityName::parse("research.public").unwrap(),
        scope: ResourceScope::Exact(ResourceId::parse(format!("session:{session}")).unwrap()),
        budget: GrantBudget {
            max_calls: Some(1),
            max_bytes: Some(1024 * 1024),
            expires_at_ms: Some(1000),
        },
    };
    let registration = super::tests::identity();
    let mut identity = registration;
    identity.workflow = ResearchWorkflowMode::Direct;
    let mut catalog = ToolCatalog::new(local_ai_core::ToolSchemaLimits::default());
    catalog
        .register(research_tool_registration(&identity).unwrap())
        .unwrap();
    let action = ActionId::new();
    let config = Sha256Digest::hash(b"bound component configuration");
    let isolation = Sha256Digest::hash(b"component session scope");
    let attempt = catalog
        .pin_attempt(
            catalog.revision(),
            &crate::ToolName::parse(RESEARCH_SELECT_TOOL).unwrap(),
            action,
            &input,
            vec![grant.clone()],
            config,
            isolation,
        )
        .unwrap_or_else(|error| panic!("pin input {input}: {error}"));
    let proposal = ActionProposal {
        action_id: action,
        session_id: session,
        correlation_id: CorrelationId::new(),
        idempotency_key: IdempotencyKey::new(),
        retry_safety: RetrySafety::Idempotent,
        action_kind: RESEARCH_SELECT_TOOL.into(),
        required_grant: grant,
        input,
    };
    ResearchToolExecutor::new(
        service,
        &capability,
        evidence,
        &catalog,
        attempt,
        config,
        isolation,
        10,
    )
    .with_source_discovery(crate::source_discovery::SourceDiscoveryBinding::Disabled)
    .with_document_references(binding)
    .execute(&proposal)
    .unwrap()
}
#[test]
fn selected_reference_binding_ignores_missing_and_poisoned_legacy_roots() {
    let poison = tempfile::tempdir().unwrap();
    std::fs::write(
        poison.path().join("owner-canary.txt"),
        b"foreign owner root must remain unchanged",
    )
    .unwrap();
    for mode in ["missing", "poison"] {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "research::reference_binding_tests::selected_reference_binding_child",
                "--ignored",
                "--nocapture",
            ])
            .env("LOCAL_AI_RESEARCH_BINDING_CHILD", mode);
        if mode == "missing" {
            command.env_remove("LOCAL_AI_PROJECT_MEMORY_ROOT");
        } else {
            command.env("LOCAL_AI_PROJECT_MEMORY_ROOT", poison.path());
        }
        let result = command.output().unwrap();
        assert!(
            result.status.success(),
            "{mode}: {} {}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
    }
    assert_eq!(std::fs::read_dir(poison.path()).unwrap().count(), 1);
    assert_eq!(
        std::fs::read(poison.path().join("owner-canary.txt")).unwrap(),
        b"foreign owner root must remain unchanged"
    );
}
#[test]
#[ignore = "spawned in explicit per-process environment by selected_reference_binding_ignores_missing_and_poisoned_legacy_roots"]
fn selected_reference_binding_child() {
    let mode = std::env::var("LOCAL_AI_RESEARCH_BINDING_CHILD").unwrap();
    let settings = presentation();
    let _scope = settings.enter();
    let owner = tempfile::tempdir().unwrap();
    let root = owner.path().canonicalize().unwrap();
    let state = tempfile::tempdir().unwrap();
    let evidence = EvidenceStore::open(state.path()).unwrap();
    let service = DirectSearch {
        evidence: &evidence,
        calls: AtomicUsize::new(0),
    };
    let session = SessionId::new();
    let binding = local_ai_research::DocumentReferenceBinding::Selected(root.clone());
    let search = invoke(
        &evidence,
        &service,
        session,
        binding.clone(),
        json!({"operation":"search_web","query":"explicit selected library component"}),
    );
    assert_eq!(search.status, ActionStatus::Passed);
    assert_eq!(service.calls.load(Ordering::SeqCst), 1);
    assert!(root.join("short-references.sqlite").exists());
    let text = "Café source text with literal s1 and facts retained exactly.\n".repeat(15);
    let body = evidence.put_bytes(text.as_bytes()).unwrap();
    let doc = local_ai_research::PublicDocument {
        version: 1,
        http_status: Some(200),
        source_id: "owner-authored-component-document".into(),
        url: "https://example.com/component".into(),
        snapshot_sha256: body.sha256,
        text_sha256: body.sha256,
        text_bytes: body.bytes,
        retrieved_at_unix_ms: 1,
    };
    let document_sha256 = evidence
        .put_bytes(&serde_json::to_vec(&doc).unwrap())
        .unwrap()
        .sha256;
    let reference = local_ai_research::PublicDocumentReference {
        document_sha256,
        document: doc,
    };
    let library = binding.open(&evidence, &session.to_string()).unwrap();
    library.issue(&reference).unwrap();
    let alias = library.source_reference(document_sha256).unwrap();
    assert_eq!(alias, "s1");
    drop(library);
    let first = invoke(
        &evidence,
        &service,
        session,
        binding.clone(),
        json!({"operation":"read_source","source_ref":alias,"max_bytes":64}),
    );
    assert_eq!(first.status, ActionStatus::Passed);
    assert!(first.output.to_string().contains("Café"));
    let cursor = first
        .output
        .pointer("/navigation/next_cursor")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();
    assert_eq!(cursor, "c1");
    let next = invoke(
        &evidence,
        &service,
        session,
        binding.clone(),
        json!({"operation":"continue_source","cursor":cursor}),
    );
    assert_eq!(next.status, ActionStatus::Passed);
    let foreign = invoke(
        &evidence,
        &service,
        SessionId::new(),
        binding.clone(),
        json!({"operation":"read_source","source_ref":"s1","max_bytes":64}),
    );
    assert_eq!(foreign.status, ActionStatus::Failed);
    let again = binding.open(&evidence, &session.to_string()).unwrap();
    assert_eq!(again.source_reference(document_sha256).unwrap(), "s1");
    drop(again);
    let disabled = invoke(
        &evidence,
        &service,
        session,
        local_ai_research::DocumentReferenceBinding::Disabled,
        json!({"operation":"read_source","source_ref":"s1","max_bytes":64}),
    );
    assert_eq!(disabled.status, ActionStatus::Failed);
    let canonical = invoke(
        &evidence,
        &service,
        session,
        local_ai_research::DocumentReferenceBinding::Disabled,
        json!({"operation":"read_source","document_sha256":document_sha256,"byte_start":0,"max_bytes":64}),
    );
    assert_eq!(canonical.status, ActionStatus::Passed);
    let invalid = invoke(
        &evidence,
        &service,
        session,
        local_ai_research::DocumentReferenceBinding::Selected(root.join("not-created")),
        json!({"operation":"search_web","query":"missing selected root must report failure once"}),
    );
    assert_eq!(invalid.status, ActionStatus::Failed);
    assert_eq!(invalid.output["error_code"], "public_document_access");
    assert_eq!(service.calls.load(Ordering::SeqCst), 2);
    if mode == "missing" {
        let legacy = invoke(
            &evidence,
            &service,
            session,
            local_ai_research::DocumentReferenceBinding::LegacyEnvironment,
            json!({"operation":"search_web","query":"legacy missing root yields a failed observation"}),
        );
        assert_eq!(legacy.status, ActionStatus::Failed);
        assert!(
            legacy.output["message"]
                .as_str()
                .unwrap()
                .contains("owner reference library unavailable")
        );
        assert_eq!(service.calls.load(Ordering::SeqCst), 3);
    }
    println!(
        "{mode}: registered Direct research.select, selected aliases/cursors, exact Unicode read, restart, cross-chat denial, disabled no fallback, failed observation no double failure; no model/provider admission claimed"
    );
}
