use flate2::{Compression, GzBuilder};
use local_ai_core::{
    BranchId, CompactionBlockId, CompactionId, ConversationId, CurationLeaseId, EventId,
    InboxEntryId, MemoryId, MessageId, OwnerId, ProfileId, ProjectId, Sha256Digest,
    WorkingContextArtifactId,
};
use local_ai_memory::{
    ClaimApplicability, CompactionBlockDraft, CompactionBlockKind, CompactionDraft,
    CompactionFidelity, ContextScope, ConversationCreate, ConversationDeletionRequest,
    CurationPolicy, CurationProposal, CurationRelation, Disposition, DispositionKind,
    MemoryAuthority, MemoryDraft, MemoryKind, MemoryScope, MemoryState, MemoryStore,
    MemoryStoreError, MessageRole, NewMessage, RecordSource, RetentionPolicy, SourceType,
    WorkingContextArtifactDraft, WorkingContextArtifactKind, WorkingContextSourceDomain,
    WorkingContextSourceRef,
};
use local_ai_store::EvidenceStore;
use rusqlite::Connection;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const WORKER_MODE: &str = "LOCAL_AI_STAGE5_CRASH_MODE";
const WORKER_DB: &str = "LOCAL_AI_STAGE5_CRASH_DB";
const WORKER_READY: &str = "LOCAL_AI_STAGE5_CRASH_READY";
const WORKER_EVIDENCE: &str = "LOCAL_AI_STAGE5_CRASH_EVIDENCE";

#[test]
#[ignore = "invoked as a killable child by the crash qualification"]
fn forced_crash_worker() {
    let mode = std::env::var(WORKER_MODE).expect("worker mode");
    let database = PathBuf::from(std::env::var(WORKER_DB).expect("worker database"));
    let ready = PathBuf::from(std::env::var(WORKER_READY).expect("worker ready path"));
    match mode.as_str() {
        "uncommitted-conversation-purge" => {
            uncommitted_conversation_purge_worker(&database, &ready);
        }
        "committed-memory" => committed_memory_worker(&database, &ready),
        "claimed-curation" => claimed_curation_worker(&database, &ready),
        "curation-response-before-settlement" => {
            curation_response_before_settlement_worker(&database, &ready);
        }
        "committed-curation" => committed_curation_worker(&database, &ready),
        "committed-compaction" => committed_compaction_worker(&database, &ready),
        "unreferenced-working-context-object" => {
            unreferenced_working_context_object_worker(&database, &ready);
        }
        "committed-working-context" => committed_working_context_worker(&database, &ready),
        "committed-conversation-purge" => committed_conversation_purge_worker(&database, &ready),
        _ => panic!("unknown crash worker mode"),
    }
}

fn uncommitted_conversation_purge_worker(database: &Path, ready: &Path) {
    let connection = Connection::open(database).expect("raw crash connection");
    connection
        .execute_batch("PRAGMA foreign_keys=ON; BEGIN IMMEDIATE;")
        .expect("begin uncommitted transaction");
    connection
        .execute_batch("DROP TRIGGER messages_no_delete;")
        .expect("drop transaction-local delete guard");
    let deleted = connection
        .execute(
            "DELETE FROM messages WHERE message_id = ?1",
            [required_env("LOCAL_AI_STAGE5_MESSAGE_ID")],
        )
        .expect("delete uncommitted message");
    assert_eq!(deleted, 1);
    signal_ready(ready);
    thread::sleep(Duration::from_secs(30));
    panic!("parent did not terminate uncommitted purge worker");
}

fn committed_memory_worker(database: &Path, ready: &Path) {
    let draft: MemoryDraft =
        serde_json::from_str(&required_env("LOCAL_AI_STAGE5_MEMORY_DRAFT")).expect("memory draft");
    let event_id = parse_event_id(&required_env("LOCAL_AI_STAGE5_EVENT_ID"));
    let mut store = MemoryStore::open(database, 3).expect("worker store");
    store
        .remember_owner(&draft, event_id)
        .expect("committed memory formation");
    signal_ready(ready);
    thread::sleep(Duration::from_secs(30));
    panic!("parent did not terminate committed worker");
}

fn claimed_curation_worker(database: &Path, ready: &Path) {
    let lease_id = parse_curation_lease_id(&required_env("LOCAL_AI_STAGE5_LEASE_ID"));
    let event_id = parse_event_id(&required_env("LOCAL_AI_STAGE5_EVENT_ID"));
    let conversation_id = parse_conversation_id(&required_env("LOCAL_AI_STAGE5_CONVERSATION_ID"));
    let mut store = MemoryStore::open(database, 400).expect("curation worker store");
    let lease = store
        .claim_curation(lease_id, event_id, 400, crash_curation_policy())
        .expect("claim curation")
        .expect("eligible curation conversation");
    assert_eq!(lease.conversation_id, conversation_id);
    signal_ready(ready);
    thread::sleep(Duration::from_secs(30));
    panic!("parent did not terminate claimed curation worker");
}

fn curation_response_before_settlement_worker(database: &Path, ready: &Path) {
    let lease_id = parse_curation_lease_id(&required_env("LOCAL_AI_STAGE5_LEASE_ID"));
    let proposal: CurationProposal =
        serde_json::from_str(&required_env("LOCAL_AI_STAGE5_CURATION_PROPOSAL"))
            .expect("curation proposal");
    let mut store = MemoryStore::open(database, 401).expect("curation response worker store");
    let lease = store
        .claim_curation(
            lease_id,
            parse_event_id(&required_env("LOCAL_AI_STAGE5_CLAIM_EVENT_ID")),
            401,
            crash_curation_policy(),
        )
        .expect("replay active curation claim")
        .expect("active curation lease");
    assert!(proposal.source_message_ids.iter().all(|source| {
        lease
            .messages
            .iter()
            .any(|message| message.message_id == *source)
    }));
    signal_ready(ready);
    thread::sleep(Duration::from_secs(30));
    panic!("parent did not terminate pre-settlement curation worker");
}

fn committed_curation_worker(database: &Path, ready: &Path) {
    let lease_id = parse_curation_lease_id(&required_env("LOCAL_AI_STAGE5_LEASE_ID"));
    let event_id = parse_event_id(&required_env("LOCAL_AI_STAGE5_EVENT_ID"));
    let proposal: CurationProposal =
        serde_json::from_str(&required_env("LOCAL_AI_STAGE5_CURATION_PROPOSAL"))
            .expect("curation proposal");
    let mut store = MemoryStore::open(database, 402).expect("curation settlement worker store");
    store
        .settle_curation(
            lease_id,
            event_id,
            &[proposal],
            &ClaimApplicability::default(),
            402,
            crash_curation_policy(),
        )
        .expect("committed curation settlement");
    signal_ready(ready);
    thread::sleep(Duration::from_secs(30));
    panic!("parent did not terminate committed curation worker");
}

fn committed_compaction_worker(database: &Path, ready: &Path) {
    let draft: CompactionDraft =
        serde_json::from_str(&required_env("LOCAL_AI_STAGE5_COMPACTION_DRAFT"))
            .expect("compaction draft");
    let event_id = parse_event_id(&required_env("LOCAL_AI_STAGE5_EVENT_ID"));
    let mut store =
        MemoryStore::open(database, draft.created_at_ms).expect("compaction worker store");
    store
        .publish_compaction(&draft, event_id)
        .expect("committed compaction");
    signal_ready(ready);
    thread::sleep(Duration::from_secs(30));
    panic!("parent did not terminate committed compaction worker");
}

fn unreferenced_working_context_object_worker(_database: &Path, ready: &Path) {
    let evidence = EvidenceStore::open(required_env(WORKER_EVIDENCE)).expect("worker evidence");
    let content = required_env("LOCAL_AI_STAGE5_ORPHAN_OBJECT");
    let compressed = canonical_test_gzip(content.as_bytes());
    let receipt = evidence
        .put_bytes(&compressed)
        .expect("unreferenced evidence object");
    assert_eq!(receipt.sha256, Sha256Digest::hash(&compressed));
    signal_ready(ready);
    thread::sleep(Duration::from_secs(30));
    panic!("parent did not terminate object-before-publication worker");
}

fn committed_working_context_worker(database: &Path, ready: &Path) {
    let evidence = EvidenceStore::open(required_env(WORKER_EVIDENCE)).expect("worker evidence");
    let draft: WorkingContextArtifactDraft =
        serde_json::from_str(&required_env("LOCAL_AI_STAGE5_ARTIFACT_DRAFT"))
            .expect("working-context draft");
    let event_id = parse_event_id(&required_env("LOCAL_AI_STAGE5_EVENT_ID"));
    let mut store =
        MemoryStore::open(database, draft.created_at_ms).expect("artifact worker store");
    store
        .publish_working_context_artifact(&draft, event_id, &evidence)
        .expect("committed working-context artifact");
    signal_ready(ready);
    thread::sleep(Duration::from_secs(30));
    panic!("parent did not terminate committed artifact worker");
}

fn committed_conversation_purge_worker(database: &Path, ready: &Path) {
    let request: ConversationDeletionRequest =
        serde_json::from_str(&required_env("LOCAL_AI_STAGE5_DELETION_REQUEST"))
            .expect("conversation deletion request");
    let mut store = MemoryStore::open(database, request.occurred_at_ms).expect("worker store");
    store
        .delete_conversation(&request)
        .expect("committed conversation purge");
    signal_ready(ready);
    thread::sleep(Duration::from_secs(30));
    panic!("parent did not terminate committed purge worker");
}

fn signal_ready(path: &Path) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .expect("create ready marker");
    file.write_all(b"committed-boundary-reached\n")
        .expect("write ready marker");
    file.sync_all().expect("sync ready marker");
}

fn required_env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("missing worker environment: {name}"))
}

fn parse_event_id(value: &str) -> EventId {
    uuid::Uuid::parse_str(value)
        .map(EventId::from_uuid)
        .expect("event identity")
}

fn parse_curation_lease_id(value: &str) -> CurationLeaseId {
    uuid::Uuid::parse_str(value)
        .map(CurationLeaseId::from_uuid)
        .expect("curation lease identity")
}

fn parse_conversation_id(value: &str) -> ConversationId {
    uuid::Uuid::parse_str(value)
        .map(ConversationId::from_uuid)
        .expect("conversation identity")
}

fn canonical_test_gzip(content: &[u8]) -> Vec<u8> {
    let mut encoder = GzBuilder::new()
        .mtime(0)
        .operating_system(255)
        .write(Vec::new(), Compression::new(6));
    encoder
        .write_all(content)
        .expect("write deterministic gzip fixture");
    encoder.finish().expect("finish deterministic gzip fixture")
}

const fn crash_curation_policy() -> CurationPolicy {
    CurationPolicy {
        minimum_owner_messages: 2,
        idle_interval_ms: 10,
        lease_duration_ms: 100_000,
        maximum_messages_per_batch: 10,
        candidate_ttl_ms: 100_000,
    }
}

fn wait_until_ready(child: &mut Child, ready: &Path) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !ready.exists() {
        if let Some(status) = child.try_wait().expect("poll crash worker") {
            panic!("crash worker exited before ready marker: {status}");
        }
        assert!(Instant::now() < deadline, "crash worker readiness timeout");
        thread::sleep(Duration::from_millis(10));
    }
}

fn kill_after_ready(mut child: Child, ready: &Path) {
    wait_until_ready(&mut child, ready);
    child.kill().expect("force worker termination");
    let status = child.wait().expect("reap crash worker");
    assert!(!status.success(), "forced worker unexpectedly succeeded");
}

struct CrashFixture {
    root: TempDir,
    database: PathBuf,
    evidence: EvidenceStore,
    conversation: ConversationId,
    conversation_sha256: Sha256Digest,
    branch: BranchId,
    scope: ContextScope,
}

impl CrashFixture {
    fn new() -> Self {
        let root = TempDir::new().expect("temporary qualification root");
        let database = root.path().join("memory.sqlite3");
        let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence store");
        let conversation = ConversationId::new();
        let branch = BranchId::new();
        let scope = ContextScope {
            owner_id: OwnerId::new(),
            profile_id: Some(ProfileId::new()),
            project_id: Some(ProjectId::new()),
            conversation_id: Some(conversation),
        };
        let mut store = MemoryStore::open(&database, 1).expect("store");
        let conversation_record = store
            .create_conversation(&ConversationCreate {
                conversation_id: conversation,
                initial_branch_id: branch,
                scope: scope.clone(),
                temporary: false,
                contribution_enabled: true,
                created_at_ms: 100,
            })
            .expect("conversation");
        let conversation_sha256 = Sha256Digest::hash(
            serde_json::to_string(&conversation_record)
                .expect("conversation JSON")
                .as_bytes(),
        );
        Self {
            root,
            database,
            evidence,
            conversation,
            conversation_sha256,
            branch,
            scope,
        }
    }

    fn worker_command(&self, mode: &str, ready: &Path) -> Command {
        let mut command = Command::new(std::env::current_exe().expect("test executable"));
        command
            .arg("--ignored")
            .arg("--exact")
            .arg("forced_crash_worker")
            .arg("--nocapture")
            .env(WORKER_MODE, mode)
            .env(WORKER_DB, &self.database)
            .env(WORKER_READY, ready);
        command
    }
}

fn verify_uncommitted_rollback(fixture: &CrashFixture) {
    let mut store = MemoryStore::open(&fixture.database, 2).expect("open rollback fixture");
    let message = store
        .append_message(&NewMessage {
            message_id: MessageId::new(),
            conversation_id: fixture.conversation,
            branch_id: fixture.branch,
            role: MessageRole::Controller,
            content: "committed row must survive an interrupted purge".into(),
            occurred_at_ms: 110,
            parent_message_id: None,
            retry_of_message_id: None,
            edit_of_message_id: None,
        })
        .expect("committed rollback canary");
    drop(store);
    let uncommitted_ready = fixture.root.path().join("uncommitted.ready");
    let child = fixture
        .worker_command("uncommitted-conversation-purge", &uncommitted_ready)
        .env("LOCAL_AI_STAGE5_MESSAGE_ID", message.message_id.to_string())
        .spawn()
        .expect("spawn parameterized crash worker");
    kill_after_ready(child, &uncommitted_ready);

    let reopened = MemoryStore::open(&fixture.database, 2).expect("reopen after rollback");
    assert_eq!(
        reopened
            .message_page(fixture.conversation, fixture.branch, None, 10)
            .expect("post-crash history")
            .messages,
        vec![message]
    );
    let raw = Connection::open(&fixture.database).expect("raw trigger check");
    let delete_guard_count: i64 = raw
        .query_row(
            "SELECT COUNT(*) FROM sqlite_schema
             WHERE type = 'trigger' AND name = 'messages_no_delete'",
            [],
            |row| row.get(0),
        )
        .expect("delete guard count");
    assert_eq!(delete_guard_count, 1);
    reopened
        .logical_integrity_report(&fixture.evidence)
        .expect("post-rollback logical integrity");
}

fn prepare_memory_draft(fixture: &CrashFixture) -> MemoryDraft {
    let mut store = MemoryStore::open(&fixture.database, 3).expect("reopen for source");
    let owner_message = NewMessage {
        message_id: MessageId::new(),
        conversation_id: fixture.conversation,
        branch_id: fixture.branch,
        role: MessageRole::Owner,
        content: "Remember the committed crash canary.".into(),
        occurred_at_ms: 120,
        parent_message_id: None,
        retry_of_message_id: None,
        edit_of_message_id: None,
    };
    let (owner_record, inbox, _) = store
        .enqueue_owner_message(&owner_message, InboxEntryId::new(), "America/Phoenix", 100)
        .expect("owner source");
    store
        .commit_disposition(
            &Disposition {
                disposition_id: local_ai_core::DispositionId::new(),
                inbox_entry_id: inbox.inbox_entry_id,
                kind: DispositionKind::Control,
                goal_id: None,
                plan_id: None,
                plan_revision: None,
                occurred_at_ms: 121,
                rationale: "explicit memory control".into(),
            },
            &fixture.scope,
        )
        .expect("source authorization");
    MemoryDraft {
        memory_id: MemoryId::new(),
        expected_prior: None,
        scope_kind: MemoryScope::Project,
        scope: ContextScope {
            conversation_id: None,
            ..fixture.scope.clone()
        },
        applicability: ClaimApplicability::default(),
        kind: MemoryKind::Constraint,
        content: "Committed crash canary survives controller termination.".into(),
        sources: vec![RecordSource {
            source_type: SourceType::OwnerMessage,
            source_id: owner_record.message_id.to_string(),
            source_sha256: owner_record.integrity_sha256,
            provenance: "exact committed owner source".into(),
        }],
        provenance: "owner-authorized crash qualification".into(),
        derivation: None,
        authority: MemoryAuthority::OwnerExplicit,
        created_at_ms: 130,
        observed_at_ms: 129,
        valid_from_ms: None,
        valid_until_ms: None,
        retention: RetentionPolicy {
            expires_at_ms: None,
            delete_when_all_sources_deleted: true,
        },
        supersedes: None,
        corrects: None,
    }
}

fn verify_committed_reconciliation(fixture: &CrashFixture) {
    let draft = prepare_memory_draft(fixture);
    let committed_ready = fixture.root.path().join("committed.ready");
    let event_id = EventId::new();
    let child = fixture
        .worker_command("committed-memory", &committed_ready)
        .env(
            "LOCAL_AI_STAGE5_MEMORY_DRAFT",
            serde_json::to_string(&draft).expect("serialize draft"),
        )
        .env("LOCAL_AI_STAGE5_EVENT_ID", event_id.to_string())
        .spawn()
        .expect("spawn committed crash worker");
    kill_after_ready(child, &committed_ready);

    let mut reconciled = MemoryStore::open(&fixture.database, 4).expect("reopen committed state");
    let record = reconciled
        .current_memory(draft.memory_id)
        .expect("reconcile committed memory ID");
    assert_eq!(record.state, MemoryState::OWNER_APPROVED);
    assert_eq!(record.content, draft.content);
    assert!(matches!(
        reconciled.remember_owner(&draft, event_id),
        Err(MemoryStoreError::StaleRevision)
    ));
    let report = reconciled
        .logical_integrity_report(&fixture.evidence)
        .expect("post-commit logical integrity");
    assert_eq!(report.messages, 2);
    assert_eq!(report.memory_versions, 1);
    assert_ne!(
        report.logical_state_sha256,
        Sha256Digest::from_bytes([0; 32])
    );
}

#[allow(clippy::too_many_lines)] // Keep each killed curation boundary and its exact reconciliation in causal order.
fn verify_curation_crash_boundaries(fixture: &CrashFixture) {
    let conversation_id = ConversationId::new();
    let branch_id = BranchId::new();
    let scope = ContextScope {
        conversation_id: Some(conversation_id),
        ..fixture.scope.clone()
    };
    let mut store = MemoryStore::open(&fixture.database, 300).expect("curation setup store");
    store
        .create_conversation(&ConversationCreate {
            conversation_id,
            initial_branch_id: branch_id,
            scope: scope.clone(),
            temporary: false,
            contribution_enabled: true,
            created_at_ms: 300,
        })
        .expect("curation conversation");
    let (source, source_inbox, _) = store
        .enqueue_owner_message(
            &NewMessage {
                message_id: MessageId::new(),
                conversation_id,
                branch_id,
                role: MessageRole::Owner,
                content: "Please remember that the crash curation beacon is violet.".into(),
                occurred_at_ms: 310,
                parent_message_id: None,
                retry_of_message_id: None,
                edit_of_message_id: None,
            },
            InboxEntryId::new(),
            "America/Phoenix",
            300,
        )
        .expect("curation source");
    let (_, eligibility_inbox, _) = store
        .enqueue_owner_message(
            &NewMessage {
                message_id: MessageId::new(),
                conversation_id,
                branch_id,
                role: MessageRole::Owner,
                content: "Continue after retaining that preference.".into(),
                occurred_at_ms: 320,
                parent_message_id: Some(source.message_id),
                retry_of_message_id: None,
                edit_of_message_id: None,
            },
            InboxEntryId::new(),
            "America/Phoenix",
            300,
        )
        .expect("curation eligibility message");
    for (inbox, kind, at_ms) in [
        (&source_inbox, DispositionKind::Control, 321),
        (&eligibility_inbox, DispositionKind::AnswerOnly, 322),
    ] {
        store
            .commit_disposition(
                &Disposition {
                    disposition_id: local_ai_core::DispositionId::new(),
                    inbox_entry_id: inbox.inbox_entry_id,
                    kind,
                    goal_id: None,
                    plan_id: None,
                    plan_revision: None,
                    occurred_at_ms: at_ms,
                    rationale: "crash qualification curation disposition".into(),
                },
                &scope,
            )
            .expect("curation disposition");
    }
    drop(store);

    let lease_id = CurationLeaseId::new();
    let claim_event_id = EventId::new();
    let claim_ready = fixture.root.path().join("curation-claim.ready");
    let child = fixture
        .worker_command("claimed-curation", &claim_ready)
        .env("LOCAL_AI_STAGE5_LEASE_ID", lease_id.to_string())
        .env("LOCAL_AI_STAGE5_EVENT_ID", claim_event_id.to_string())
        .env(
            "LOCAL_AI_STAGE5_CONVERSATION_ID",
            conversation_id.to_string(),
        )
        .spawn()
        .expect("spawn claimed curation worker");
    kill_after_ready(child, &claim_ready);

    let mut reopened = MemoryStore::open(&fixture.database, 401).expect("reopen claimed curation");
    let lease = reopened
        .claim_curation(lease_id, claim_event_id, 401, crash_curation_policy())
        .expect("replay claimed curation")
        .expect("persisted curation lease");
    assert_eq!(lease.conversation_id, conversation_id);
    assert_eq!(lease.messages.len(), 2);
    let proposal = CurationProposal {
        topic_key: "preference.crash_curation_beacon".into(),
        relation: CurationRelation::New,
        scope_kind: MemoryScope::Profile,
        kind: MemoryKind::Preference,
        content: "Crash curation beacon is violet.".into(),
        source_message_ids: vec![source.message_id],
        confidence_micros: 950_000,
        importance_micros: 700_000,
        confidence_reason: "exact owner remember request".into(),
    };
    let proposal_json = serde_json::to_string(&proposal).expect("serialize curation proposal");
    let before_response_crash = reopened
        .logical_integrity_report(&fixture.evidence)
        .expect("pre-response-crash logical state");
    drop(reopened);

    let response_ready = fixture.root.path().join("curation-response.ready");
    let child = fixture
        .worker_command("curation-response-before-settlement", &response_ready)
        .env("LOCAL_AI_STAGE5_LEASE_ID", lease_id.to_string())
        .env("LOCAL_AI_STAGE5_CLAIM_EVENT_ID", claim_event_id.to_string())
        .env("LOCAL_AI_STAGE5_CURATION_PROPOSAL", &proposal_json)
        .spawn()
        .expect("spawn pre-settlement curation worker");
    kill_after_ready(child, &response_ready);
    let reopened = MemoryStore::open(&fixture.database, 401).expect("reopen pre-settlement state");
    assert_eq!(
        reopened
            .logical_integrity_report(&fixture.evidence)
            .expect("post-response-crash logical state"),
        before_response_crash
    );
    drop(reopened);

    let settlement_event_id = EventId::new();
    let settlement_ready = fixture.root.path().join("curation-settlement.ready");
    let child = fixture
        .worker_command("committed-curation", &settlement_ready)
        .env("LOCAL_AI_STAGE5_LEASE_ID", lease_id.to_string())
        .env("LOCAL_AI_STAGE5_EVENT_ID", settlement_event_id.to_string())
        .env("LOCAL_AI_STAGE5_CURATION_PROPOSAL", &proposal_json)
        .spawn()
        .expect("spawn committed curation worker");
    kill_after_ready(child, &settlement_ready);
    let mut reconciled =
        MemoryStore::open(&fixture.database, 403).expect("reopen committed curation");
    let topics = reconciled
        .settle_curation(
            lease_id,
            settlement_event_id,
            &[proposal],
            &ClaimApplicability::default(),
            403,
            crash_curation_policy(),
        )
        .expect("reconcile exact curation settlement");
    assert_eq!(topics.len(), 1);
    let topic = reconciled
        .current_topic(topics[0].topic_id)
        .expect("committed topic");
    assert!(topic.explicit_owner);
    assert_eq!(topic.current_memory, topics[0].current_memory);
    let report = reconciled
        .logical_integrity_report(&fixture.evidence)
        .expect("post-curation logical integrity");
    assert_eq!(report.memory_topics, 1);
    assert_eq!(report.topic_observations, 1);
}

#[allow(clippy::too_many_lines)] // Keep object-before-manifest and post-commit recovery visibly ordered.
fn verify_compaction_and_artifact_crash_boundaries(fixture: &CrashFixture) {
    let conversation_id = ConversationId::new();
    let branch_id = BranchId::new();
    let scope = ContextScope {
        conversation_id: Some(conversation_id),
        ..fixture.scope.clone()
    };
    let mut store = MemoryStore::open(&fixture.database, 500).expect("compaction setup store");
    store
        .create_conversation(&ConversationCreate {
            conversation_id,
            initial_branch_id: branch_id,
            scope: scope.clone(),
            temporary: false,
            contribution_enabled: true,
            created_at_ms: 500,
        })
        .expect("compaction conversation");
    let (owner, _, _) = store
        .enqueue_owner_message(
            &NewMessage {
                message_id: MessageId::new(),
                conversation_id,
                branch_id,
                role: MessageRole::Owner,
                content: "Preserve this exact crash-resume goal.".into(),
                occurred_at_ms: 510,
                parent_message_id: None,
                retry_of_message_id: None,
                edit_of_message_id: None,
            },
            InboxEntryId::new(),
            "America/Phoenix",
            500,
        )
        .expect("compaction owner message");
    let assistant = store
        .append_message(&NewMessage {
            message_id: MessageId::new(),
            conversation_id,
            branch_id,
            role: MessageRole::Assistant,
            content: "The unresolved check is crash-bound publication.".into(),
            occurred_at_ms: 520,
            parent_message_id: Some(owner.message_id),
            retry_of_message_id: None,
            edit_of_message_id: None,
        })
        .expect("compaction assistant message");
    drop(store);

    let draft = CompactionDraft {
        compaction_id: CompactionId::new(),
        expected_previous: None,
        scope: scope.clone(),
        conversation_id,
        branch_id,
        through_seq: assistant.seq,
        blocks: vec![
            CompactionBlockDraft {
                block_id: CompactionBlockId::new(),
                kind: CompactionBlockKind::Goal,
                fidelity: CompactionFidelity::Exact,
                content: owner.content.clone(),
                source_message_ids: vec![owner.message_id],
            },
            CompactionBlockDraft {
                block_id: CompactionBlockId::new(),
                kind: CompactionBlockKind::OpenLoop,
                fidelity: CompactionFidelity::Exact,
                content: assistant.content.clone(),
                source_message_ids: vec![assistant.message_id],
            },
        ],
        created_at_ms: 600,
    };
    let compaction_ready = fixture.root.path().join("compaction-commit.ready");
    let child = fixture
        .worker_command("committed-compaction", &compaction_ready)
        .env(
            "LOCAL_AI_STAGE5_COMPACTION_DRAFT",
            serde_json::to_string(&draft).expect("serialize compaction draft"),
        )
        .env("LOCAL_AI_STAGE5_EVENT_ID", EventId::new().to_string())
        .spawn()
        .expect("spawn committed compaction worker");
    kill_after_ready(child, &compaction_ready);
    let store = MemoryStore::open(&fixture.database, 601).expect("reopen compaction");
    let compaction = store
        .current_compaction(&scope, conversation_id, branch_id)
        .expect("reconcile current compaction");
    assert_eq!(compaction.compaction_id, draft.compaction_id);
    assert_eq!(compaction.source_message_count, 2);
    assert_eq!(compaction.blocks.len(), 2);
    let before_orphan = store
        .logical_integrity_report(&fixture.evidence)
        .expect("pre-object logical state");
    assert_eq!(before_orphan.working_context_artifacts, 0);
    drop(store);

    let evidence_root = fixture.root.path().join("evidence");
    let orphan_content = "object persisted before its manifest transaction";
    let orphan_ready = fixture.root.path().join("working-context-orphan.ready");
    let child = fixture
        .worker_command("unreferenced-working-context-object", &orphan_ready)
        .env(WORKER_EVIDENCE, &evidence_root)
        .env("LOCAL_AI_STAGE5_ORPHAN_OBJECT", orphan_content)
        .spawn()
        .expect("spawn object-before-publication worker");
    kill_after_ready(child, &orphan_ready);
    let orphan_compressed = canonical_test_gzip(orphan_content.as_bytes());
    assert!(
        fixture
            .evidence
            .object_path(Sha256Digest::hash(&orphan_compressed))
            .is_file()
    );
    let store = MemoryStore::open(&fixture.database, 602).expect("reopen after orphan object");
    assert_eq!(
        store
            .logical_integrity_report(&fixture.evidence)
            .expect("unreferenced object does not publish state"),
        before_orphan
    );
    drop(store);

    let applicability = ClaimApplicability {
        task_id: None,
        branch_id: Some(branch_id),
        workspace_revision: Some("crash-workspace-revision".into()),
    };
    let artifact_content = "Resume from the exact crash-bound compaction.";
    let artifact = WorkingContextArtifactDraft {
        artifact_id: WorkingContextArtifactId::new(),
        scope: scope.clone(),
        applicability: applicability.clone(),
        kind: WorkingContextArtifactKind::ConversationArchive,
        content: artifact_content.into(),
        sources: vec![WorkingContextSourceRef {
            domain: WorkingContextSourceDomain::Compaction,
            source_id: compaction.compaction_id.to_string(),
            version: Some(compaction.version),
            integrity_sha256: compaction.integrity_sha256,
        }],
        created_at_ms: 700,
        expires_at_ms: None,
    };
    let artifact_ready = fixture.root.path().join("working-context-commit.ready");
    let child = fixture
        .worker_command("committed-working-context", &artifact_ready)
        .env(WORKER_EVIDENCE, &evidence_root)
        .env(
            "LOCAL_AI_STAGE5_ARTIFACT_DRAFT",
            serde_json::to_string(&artifact).expect("serialize artifact draft"),
        )
        .env("LOCAL_AI_STAGE5_EVENT_ID", EventId::new().to_string())
        .spawn()
        .expect("spawn committed artifact worker");
    kill_after_ready(child, &artifact_ready);
    let reopened = MemoryStore::open(&fixture.database, 701).expect("reopen artifact");
    let (record, content) = reopened
        .read_working_context_artifact(
            artifact.artifact_id,
            &scope,
            &applicability,
            701,
            &fixture.evidence,
        )
        .expect("reconcile committed working-context artifact");
    assert_eq!(record.artifact_id, artifact.artifact_id);
    assert_eq!(content, artifact_content);
    let report = reopened
        .logical_integrity_report(&fixture.evidence)
        .expect("post-artifact logical integrity");
    assert_eq!(report.compaction_revisions, 1);
    assert_eq!(report.working_context_artifacts, 1);
    assert_eq!(report.working_context_artifact_sources, 1);
}

fn verify_committed_conversation_deletion_reconciliation(fixture: &CrashFixture) {
    let before = MemoryStore::open(&fixture.database, 199)
        .expect("open pre-deletion state")
        .logical_integrity_report(&fixture.evidence)
        .expect("pre-deletion logical integrity");
    let request = ConversationDeletionRequest {
        operation_id: EventId::new(),
        authorizing_owner_id: fixture.scope.owner_id,
        conversation_id: fixture.conversation,
        expected_conversation_sha256: fixture.conversation_sha256,
        occurred_at_ms: 200,
    };
    let committed_ready = fixture.root.path().join("committed-purge.ready");
    let child = fixture
        .worker_command("committed-conversation-purge", &committed_ready)
        .env(
            "LOCAL_AI_STAGE5_DELETION_REQUEST",
            serde_json::to_string(&request).expect("serialize deletion request"),
        )
        .spawn()
        .expect("spawn committed purge worker");
    kill_after_ready(child, &committed_ready);

    let mut reconciled = MemoryStore::open(&fixture.database, 201).expect("reopen deleted state");
    let receipt = reconciled
        .delete_conversation(&request)
        .expect("reconcile exact deletion receipt");
    assert_eq!(receipt.counts.messages, 2);
    assert_eq!(receipt.counts.branches, 1);
    let report = reconciled
        .logical_integrity_report(&fixture.evidence)
        .expect("post-deletion logical integrity");
    assert_eq!(report.conversations + 1, before.conversations);
    assert_eq!(
        report.messages
            + usize::try_from(receipt.counts.messages).expect("deleted message count fits usize"),
        before.messages
    );
    assert_eq!(
        report.conversation_deletion_tombstones,
        before.conversation_deletion_tombstones + 1
    );
}

#[test]
fn forced_interruption_rolls_back_or_reconciles_at_exact_commit_boundary() {
    let fixture = CrashFixture::new();
    verify_uncommitted_rollback(&fixture);
    verify_committed_reconciliation(&fixture);
    verify_curation_crash_boundaries(&fixture);
    verify_compaction_and_artifact_crash_boundaries(&fixture);
    verify_committed_conversation_deletion_reconciliation(&fixture);
}
