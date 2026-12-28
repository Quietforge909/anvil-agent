use local_ai_core::{
    AttachmentId, BranchId, ConversationId, EventId, InboxEntryId, MessageId, OwnerId, ProfileId,
    ProjectId, Sha256Digest,
};
use local_ai_memory::{
    ContextScope, ConversationCreate, ConversationDeletionRequest, MemoryStore, MemoryStoreError,
    MessageRole, NewMessage, TurnAttachmentContentMode, TurnAttachmentDraft,
};
use local_ai_store::EvidenceStore;
use std::fs;
use tempfile::TempDir;

struct Fixture {
    _root: TempDir,
    database: std::path::PathBuf,
    evidence: EvidenceStore,
    owner_id: OwnerId,
    conversation_id: ConversationId,
    branch_id: BranchId,
    message_id: MessageId,
    conversation_sha256: Sha256Digest,
}

impl Fixture {
    fn new() -> Self {
        let root = TempDir::new().expect("temporary root");
        let database = root.path().join("memory.sqlite3");
        let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence store");
        let owner_id = OwnerId::new();
        let conversation_id = ConversationId::new();
        let branch_id = BranchId::new();
        let message_id = MessageId::new();
        let mut store = MemoryStore::open(&database, 100).expect("memory store");
        let conversation = store
            .create_conversation(&ConversationCreate {
                conversation_id,
                initial_branch_id: branch_id,
                scope: ContextScope {
                    owner_id,
                    profile_id: Some(ProfileId::new()),
                    project_id: Some(ProjectId::new()),
                    conversation_id: Some(conversation_id),
                },
                temporary: false,
                contribution_enabled: true,
                created_at_ms: 100,
            })
            .expect("conversation");
        store
            .enqueue_owner_message(
                &NewMessage {
                    message_id,
                    conversation_id,
                    branch_id,
                    role: MessageRole::Owner,
                    content: "Please inspect the exact attached source file.".into(),
                    occurred_at_ms: 200,
                    parent_message_id: None,
                    retry_of_message_id: None,
                    edit_of_message_id: None,
                },
                InboxEntryId::new(),
                "America/Phoenix",
                100,
            )
            .expect("owner message");
        drop(store);
        Self {
            _root: root,
            database,
            evidence,
            owner_id,
            conversation_id,
            branch_id,
            message_id,
            conversation_sha256: Sha256Digest::hash(
                serde_json::to_string(&conversation)
                    .expect("conversation JSON")
                    .as_bytes(),
            ),
        }
    }

    fn store(&self) -> MemoryStore {
        MemoryStore::open(&self.database, 300).expect("reopen memory store")
    }

    fn draft(&self, name: &str, media_type: &str, bytes: usize) -> TurnAttachmentDraft {
        TurnAttachmentDraft {
            attachment_id: AttachmentId::new(),
            exposure_id: EventId::new(),
            authorizing_owner_id: self.owner_id,
            conversation_id: self.conversation_id,
            branch_id: self.branch_id,
            message_id: self.message_id,
            original_name: name.into(),
            relative_path: format!("src/{name}"),
            media_type: media_type.into(),
            declared_bytes: u64::try_from(bytes).expect("payload length"),
            observed_at_ms: 210,
            recorded_at_ms: 220,
        }
    }
}

#[test]
fn exact_turn_attachment_is_content_addressed_restart_safe_and_idempotent() {
    let fixture = Fixture::new();
    let payload = b"fn answer() -> u32 { 42 }\n";
    let draft = fixture.draft("answer.rs", "text/x-rust", payload.len());
    let mut store = fixture.store();
    let admitted = store
        .admit_turn_attachment(&fixture.evidence, &draft, payload)
        .expect("admit attachment");
    assert_eq!(
        admitted.content_mode,
        TurnAttachmentContentMode::UntrustedUtf8
    );
    assert_eq!(admitted.object_sha256, Sha256Digest::hash(payload));
    assert!(!admitted.grants_capability);
    assert_eq!(
        store
            .admit_turn_attachment(&fixture.evidence, &draft, payload)
            .expect("exact replay"),
        admitted
    );
    assert_eq!(
        store
            .read_turn_attachment_text(&fixture.evidence, fixture.owner_id, draft.attachment_id)
            .expect("verified text"),
        String::from_utf8(payload.to_vec()).expect("fixture UTF-8")
    );
    let report = store
        .logical_integrity_report(&fixture.evidence)
        .expect("logical audit");
    assert_eq!(report.turn_attachments, 1);
    assert_eq!(report.external_context_exposures, 1);
    drop(store);

    let reopened = fixture.store();
    let listed = reopened
        .turn_attachments(
            &fixture.evidence,
            fixture.owner_id,
            fixture.conversation_id,
            Some(fixture.message_id),
        )
        .expect("restart-safe list");
    assert_eq!(listed, vec![admitted]);
    assert!(matches!(
        reopened.read_turn_attachment_text(&fixture.evidence, OwnerId::new(), draft.attachment_id,),
        Err(MemoryStoreError::NotFound)
    ));
}

#[test]
fn traversal_secret_scope_and_identity_reuse_fail_closed() {
    let fixture = Fixture::new();
    let mut store = fixture.store();
    let payload = b"pub const VALUE: u8 = 7;\n";
    let mut traversal = fixture.draft("safe.rs", "text/x-rust", payload.len());
    traversal.relative_path = "../safe.rs".into();
    assert!(matches!(
        store.admit_turn_attachment(&fixture.evidence, &traversal, payload),
        Err(MemoryStoreError::InvalidInput("turn attachment"))
    ));

    let secret = b"api_key = 'abcdefghijklmno'\n";
    let secret_draft = fixture.draft("secret.txt", "text/plain", secret.len());
    assert!(matches!(
        store.admit_turn_attachment(&fixture.evidence, &secret_draft, secret),
        Err(MemoryStoreError::SuspectedSecret { .. })
    ));

    let mut wrong_owner = fixture.draft("owner.rs", "text/x-rust", payload.len());
    wrong_owner.authorizing_owner_id = OwnerId::new();
    assert!(matches!(
        store.admit_turn_attachment(&fixture.evidence, &wrong_owner, payload),
        Err(MemoryStoreError::NotFound)
    ));

    let draft = fixture.draft("stable.rs", "text/x-rust", payload.len());
    store
        .admit_turn_attachment(&fixture.evidence, &draft, payload)
        .expect("initial identity");
    let replacement = b"pub const VALUE: u8 = 9;\n";
    assert_eq!(replacement.len(), payload.len());
    assert!(matches!(
        store.admit_turn_attachment(&fixture.evidence, &draft, replacement),
        Err(MemoryStoreError::StaleRevision)
    ));
}

#[test]
fn opaque_payload_is_metadata_only_and_evidence_drift_is_detected() {
    let fixture = Fixture::new();
    let payload = b"\0\x09BITSTREAM\xff";
    let draft = fixture.draft("design.bit", "application/octet-stream", payload.len());
    let mut store = fixture.store();
    let admitted = store
        .admit_turn_attachment(&fixture.evidence, &draft, payload)
        .expect("metadata-only attachment");
    assert_eq!(
        admitted.content_mode,
        TurnAttachmentContentMode::MetadataOnly
    );
    assert!(matches!(
        store.read_turn_attachment_text(&fixture.evidence, fixture.owner_id, draft.attachment_id),
        Err(MemoryStoreError::AttachmentMetadataOnly)
    ));
    fs::write(
        fixture.evidence.object_path(admitted.object_sha256),
        b"tampered bytes",
    )
    .expect("tamper fixture");
    assert!(
        store
            .turn_attachments(
                &fixture.evidence,
                fixture.owner_id,
                fixture.conversation_id,
                None,
            )
            .is_err()
    );
}

#[test]
fn conversation_purge_counts_manifest_and_returns_shared_object_gc_candidate() {
    let fixture = Fixture::new();
    let payload = b"module top; endmodule\n";
    let draft = fixture.draft("top.sv", "text/plain", payload.len());
    let mut store = fixture.store();
    let admitted = store
        .admit_turn_attachment(&fixture.evidence, &draft, payload)
        .expect("attachment");
    let receipt = store
        .delete_conversation(&ConversationDeletionRequest {
            operation_id: EventId::new(),
            authorizing_owner_id: fixture.owner_id,
            conversation_id: fixture.conversation_id,
            expected_conversation_sha256: fixture.conversation_sha256,
            occurred_at_ms: 400,
        })
        .expect("conversation purge");
    assert_eq!(receipt.counts.turn_attachments, 1);
    assert!(
        receipt
            .evidence_gc_candidates
            .contains(&admitted.object_sha256)
    );
    assert!(fixture.evidence.verify(admitted.object_sha256).is_ok());
    let report = store
        .logical_integrity_report(&fixture.evidence)
        .expect("post-purge logical audit");
    assert_eq!(report.turn_attachments, 0);
}
