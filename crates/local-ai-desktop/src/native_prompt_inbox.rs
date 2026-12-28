//! Native owner FIFO admission into the existing Core follow-up journal.
//! Queue acceptance and Core admission have separate, replayable receipts.
use crate::owner_ui_registry::{ChatRecord, ChatTarget, RecordState};
use local_ai_core::{
    ConversationId, FinishReason, IdempotencyKey, ModelResponse, ModelRole, ModelTurnId,
    Sha256Digest, TaskId,
};
use local_ai_host::{filesystem::Root, private_fs};
use local_ai_memory::{ContextItem, ContextItemClass};
use local_ai_tools::{OwnerFollowupReceipt, OwnerFollowupRequest};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::Read as _;
use std::{
    io,
    path::{Path, PathBuf},
};

#[derive(Debug, thiserror::Error)]
pub enum PromptInboxError {
    #[error("Queued prompt does not match this selected chat, host, or retained revision")]
    Binding,
    #[error("This legacy queued prompt has no retained owner acceptance timestamp")]
    MissingAcceptance,
    #[error("Queued attachments need receipt-bound resolution before this prompt can be admitted")]
    AttachmentsNotReady,
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Sql(#[from] rusqlite::Error),
    #[error("Owner queue operation failed: {0}")]
    Queue(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_owner_intake::tests::{Fixture, fixture};

    fn inbox(f: &Fixture) -> NativePromptInbox {
        NativePromptInbox::open(
            &f.chat_root.join("owner-prompts.sqlite"),
            &f.chat_root,
            &f.chat,
            f.request.task_id,
            &f.request.owner_iana_zone,
            f.request.session_started_at_ms,
        )
        .unwrap()
    }
    #[test]
    fn accepted_initial_intent_and_original_clock_are_immutable_across_retry_and_edit() {
        let f = fixture();
        let id = uuid::Uuid::new_v4().to_string();
        let path = f.chat_root.join("owner-prompts.sqlite");
        let attachment = uuid::Uuid::new_v4().to_string();
        let prompt = json!({"text":"Original initial Ω prompt","thinking_effort":"high","attachments":[attachment]});
        enqueue_owner_received(
            &path,
            &f.chat_root,
            &f.chat,
            &id,
            prompt.clone(),
            1_800_000_000_002,
            true,
        )
        .unwrap();
        enqueue_owner_received(
            &path,
            &f.chat_root,
            &f.chat,
            &id,
            prompt.clone(),
            1_800_000_000_090,
            true,
        )
        .unwrap();
        let accepted = accepted_owner_prompt(&f.chat_root, &f.chat, &id)
            .unwrap()
            .unwrap();
        assert_eq!(accepted.accepted_at_ms, 1_800_000_000_002);
        assert!(accepted.durable_authorized);
        assert_eq!(accepted.prompt.attachments, vec![attachment]);
        assert_eq!(accepted.prompt.thinking_effort.as_deref(), Some("high"));
        assert!(
            enqueue_received(
                &path,
                &f.chat_root,
                &f.chat,
                &id,
                prompt.clone(),
                1_800_000_000_003
            )
            .is_err()
        );
        assert!(
            enqueue_owner_received(
                &path,
                &f.chat_root,
                &f.chat,
                &id,
                json!({"text":"Changed original"}),
                1_800_000_000_003,
                true
            )
            .is_err()
        );
        assert_eq!(
            first_eligible_owner_prompt(&path, &f.chat_root, &f.chat).unwrap(),
            Some(accepted.clone())
        );
        queue(&path,json!({"action":"edit","chat_id":f.chat.id,"id":id,"revision":1,"text":"Edited queued text"})).unwrap();
        assert_eq!(
            accepted_owner_prompt(&f.chat_root, &f.chat, &id).unwrap(),
            Some(accepted)
        );
        assert!(matches!(
            first_eligible_owner_prompt(&path, &f.chat_root, &f.chat),
            Err(PromptInboxError::Binding)
        ));
        queue(
            &path,
            json!({"action":"remove","chat_id":f.chat.id,"id":id,"revision":2}),
        )
        .unwrap();
        assert!(
            first_eligible_owner_prompt(&path, &f.chat_root, &f.chat)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn initial_selection_uses_actual_fifo_sequence_skips_cancelled_and_incomplete_adds() {
        let f = fixture();
        let path = f.chat_root.join("owner-prompts.sqlite");
        let a = uuid::Uuid::new_v4().to_string();
        let b = uuid::Uuid::new_v4().to_string();
        add(&f, &a, "Earlier queue sequence", 1_800_000_000_090);
        // Durable acceptance was written, but Add was interrupted before a FIFO
        // row existed. It is not an eligible first request until exact retry.
        let incomplete = uuid::Uuid::new_v4().to_string();
        let db = open_db(&f.chat_root, &ChatBinding::new(&f.chat).unwrap()).unwrap();
        db.execute("INSERT INTO accepted(id,received_ms,original_prompt,durable_authorized) VALUES(?,?,?,0)",params![incomplete,1_800_000_000_001_i64,serde_json::to_string(&Prompt{text:"Interrupted Add".into(),thinking_effort:None,attachments:vec![]}).unwrap()]).unwrap();
        drop(db);
        add(
            &f,
            &b,
            "Later sequence despite earlier PC clock",
            1_800_000_000_010,
        );
        assert_eq!(
            first_eligible_owner_prompt(&path, &f.chat_root, &f.chat)
                .unwrap()
                .unwrap()
                .client_request_id,
            a
        );
        queue(
            &path,
            json!({"action":"remove","chat_id":f.chat.id,"id":a,"revision":1}),
        )
        .unwrap();
        assert_eq!(
            first_eligible_owner_prompt(&path, &f.chat_root, &f.chat)
                .unwrap()
                .unwrap()
                .client_request_id,
            b
        );
        queue(&path, json!({"action":"claim","chat_id":f.chat.id})).unwrap();
        queue(
            &path,
            json!({"action":"submitted","chat_id":f.chat.id,"id":b,"revision":1}),
        )
        .unwrap();
        let accepted = first_eligible_owner_prompt(&path, &f.chat_root, &f.chat)
            .unwrap()
            .unwrap();
        assert_eq!(accepted.client_request_id, b);
        assert!(!accepted.durable_authorized);
        assert!(
            accepted_owner_prompt(&f.chat_root, &f.chat, &incomplete)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn legacy_acceptance_migration_is_explicitly_ordinary_and_never_upgrades_intent() {
        let f = fixture();
        let id = uuid::Uuid::new_v4().to_string();
        add(
            &f,
            &id,
            "Pre-authorization-schema ordinary prompt",
            1_800_000_000_005,
        );
        let db = open_db(&f.chat_root, &ChatBinding::new(&f.chat).unwrap()).unwrap();
        db.execute_batch("ALTER TABLE accepted DROP COLUMN durable_authorized")
            .unwrap();
        drop(db);
        let migrated = accepted_owner_prompt(&f.chat_root, &f.chat, &id)
            .unwrap()
            .unwrap();
        assert!(!migrated.durable_authorized);
        assert_eq!(migrated.accepted_at_ms, 1_800_000_000_005);
        assert!(enqueue_owner_received(&f.chat_root.join("owner-prompts.sqlite"),&f.chat_root,&f.chat,&id,json!({"text":"Pre-authorization-schema ordinary prompt","thinking_effort":"high","attachments":[]}),1_800_000_000_090,true).is_err());
        assert_eq!(
            accepted_owner_prompt(&f.chat_root, &f.chat, &id).unwrap(),
            Some(migrated)
        );
    }
    #[test]
    fn initial_core_receipt_cannot_change_original_owner_durable_intent() {
        let mut f = fixture();
        let path = f.chat_root.join("owner-prompts.sqlite");
        enqueue_owner_received(
            &path,
            &f.chat_root,
            &f.chat,
            &f.request_id,
            json!({"text":f.request.owner_prompt}),
            1_800_000_000_001,
            true,
        )
        .unwrap();
        let ordinary = f.initialize(false).unwrap();
        assert!(matches!(
            inbox(&f).acknowledge_initial(&f.request_id, &ordinary),
            Err(PromptInboxError::Binding)
        ));
        let queue = queue(&path, json!({"action":"list","chat_id":f.chat.id})).unwrap();
        assert_eq!(queue["items"][0]["state"], "queued");
        assert!(
            accepted_owner_prompt(&f.chat_root, &f.chat, &f.request_id)
                .unwrap()
                .unwrap()
                .durable_authorized
        );
    }
    #[test]
    fn bootstrap_claim_precedes_core_and_preserves_exact_submitted_restart_proof() {
        let mut f = fixture();
        let path = f.chat_root.join("owner-prompts.sqlite");
        enqueue_received(
            &path,
            &f.chat_root,
            &f.chat,
            &f.request_id,
            json!({"text":f.request.owner_prompt}),
            f.request.prompt_occurred_at_ms,
        )
        .unwrap();
        let first = crate::native_chat_session::NativeFirstOwnerMessage {
            request_id: f.request_id.clone(),
            text: f.request.owner_prompt.clone(),
            received_at_ms: f.request.prompt_occurred_at_ms,
            owner_iana_zone: f.request.owner_iana_zone.clone(),
            durable_authorized: false,
        };
        assert_eq!(f.message_count(), 0);
        claim_initial_before_bootstrap(&path, &f.chat_root, &f.chat, &f.request_id, &first)
            .unwrap();
        claim_initial_before_bootstrap(&path, &f.chat_root, &f.chat, &f.request_id, &first)
            .unwrap();
        assert!(
            queue(
                &path,
                json!({"action":"remove","chat_id":f.chat.id,"id":f.request_id,"revision":1})
            )
            .is_err()
        );
        assert!(queue(&path,json!({"action":"edit","chat_id":f.chat.id,"id":f.request_id,"revision":1,"text":"Raced edit"})).is_err());
        let receipt = f.initialize(false).unwrap();
        inbox(&f)
            .acknowledge_initial(&f.request_id, &receipt)
            .unwrap();
        f.reopen();
        claim_initial_before_bootstrap(&path, &f.chat_root, &f.chat, &f.request_id, &first)
            .unwrap();
        assert_eq!(f.initialize(false).unwrap(), receipt);
        assert_eq!(f.message_count(), 1);
        retain(
            &f,
            "prebootstrap-claim",
            json!({"initial":receipt,"messages":f.message_count()}),
        );
        let canceled = fixture();
        let path = canceled.chat_root.join("owner-prompts.sqlite");
        enqueue_received(
            &path,
            &canceled.chat_root,
            &canceled.chat,
            &canceled.request_id,
            json!({"text":canceled.request.owner_prompt}),
            canceled.request.prompt_occurred_at_ms,
        )
        .unwrap();
        let first = crate::native_chat_session::NativeFirstOwnerMessage {
            request_id: canceled.request_id.clone(),
            text: canceled.request.owner_prompt.clone(),
            received_at_ms: canceled.request.prompt_occurred_at_ms,
            owner_iana_zone: canceled.request.owner_iana_zone.clone(),
            durable_authorized: false,
        };
        queue(&path,json!({"action":"remove","chat_id":canceled.chat.id,"id":canceled.request_id,"revision":1})).unwrap();
        assert!(
            claim_initial_before_bootstrap(
                &path,
                &canceled.chat_root,
                &canceled.chat,
                &canceled.request_id,
                &first
            )
            .is_err()
        );
        assert_eq!(canceled.message_count(), 0);
        let bare = uuid::Uuid::new_v4().to_string();
        add(
            &canceled,
            &bare,
            "Bare submitted has no Core proof",
            canceled.request.prompt_occurred_at_ms,
        );
        queue(&path, json!({"action":"claim","chat_id":canceled.chat.id})).unwrap();
        queue(
            &path,
            json!({"action":"submitted","chat_id":canceled.chat.id,"id":bare,"revision":1}),
        )
        .unwrap();
        let first = crate::native_chat_session::NativeFirstOwnerMessage {
            request_id: bare.clone(),
            text: "Bare submitted has no Core proof".into(),
            received_at_ms: canceled.request.prompt_occurred_at_ms,
            owner_iana_zone: canceled.request.owner_iana_zone.clone(),
            durable_authorized: false,
        };
        assert!(
            claim_initial_before_bootstrap(
                &path,
                &canceled.chat_root,
                &canceled.chat,
                &bare,
                &first
            )
            .is_err()
        );
        assert_eq!(canceled.message_count(), 0);
    }
    #[test]
    fn project_followup_reopens_with_exact_original_project_profile_and_receipt() {
        let mut f = crate::native_owner_intake::tests::fixture_with_project(true);
        f.initialize(false).unwrap();
        let id = uuid::Uuid::new_v4().to_string();
        add(
            &f,
            &id,
            "Continue only this selected project",
            1_800_000_000_003,
        );
        let prepared = inbox(&f).poll_boundary().unwrap().unwrap();
        let receipt = f
            .platform
            .as_mut()
            .unwrap()
            .ingest_owner_followup(&prepared.request)
            .unwrap();
        assert_eq!(
            receipt.followup.project_id,
            f.chat.target.source_project_id()
        );
        assert!(receipt.followup.project_id.is_some());
        assert_eq!(receipt.followup.profile_id, f.request.profile_id);
        f.reopen();
        let replay = f
            .platform
            .as_mut()
            .unwrap()
            .ingest_owner_followup(&prepared.request)
            .unwrap();
        assert_eq!(receipt, replay);
        let admitted = inbox(&f).acknowledge_admitted(&prepared, &replay).unwrap();
        assert_eq!(f.message_count(), 2);
        retain(
            &f,
            "project-scope-reopen",
            json!({"prepared":prepared,"receipt":receipt,"admitted":admitted,"messages":f.message_count()}),
        );
    }
    #[test]
    #[ignore="Read-only exact imported history fixture supplied explicitly"]
    fn actual_imported_history_reports_exact_reader_stage_without_replaying_work() {
        let root=PathBuf::from(std::env::var_os("LOCAL_AI_IMPORTED_HISTORY_CHAT_ROOT").expect("imported chat root")).canonicalize().unwrap();
        let record=PathBuf::from(std::env::var_os("LOCAL_AI_IMPORTED_HISTORY_CHAT_RECORD").expect("imported chat record"));
        let chat:ChatRecord=serde_json::from_slice(&std::fs::read(record).unwrap()).unwrap();
        let core=root.join("core");
        let evidence=local_ai_store::EvidenceStore::open_existing(core.join("evidence"),64*1024*1024).expect("history stage: evidence custody");
        let history=crate::native_chat_history::NativeChatHistory::open(&core,chat.core_binding.as_ref().unwrap(),&evidence).expect("history stage: Core conversation/binding");
        let branch=history.preferred_branch_id().expect("history stage: preferred branch");
        let page=history.page(branch,local_ai_memory::MessageWindowAnchor::Latest,50).expect("history stage: page evidence");
        let mut page=serde_json::to_value(page).unwrap();
        project_attachment_history(&root,&chat,&mut page).expect("history stage: attachment projection");
    }
    #[test]
    fn imported_attachment_history_uses_signed_source_binding_without_rewriting_receipts() {
        let mut f=fixture();let queue_path=f.chat_root.join("owner-prompts.sqlite");
        let upload=uuid::Uuid::new_v4().to_string();
        let mut attachments=crate::native_attachments::AttachmentStore::open(&f.chat_root,&f.chat).unwrap();
        let uploaded=attachments.save(&upload,"input.txt",5,&mut &b"first"[..]).unwrap();
        enqueue_received(&queue_path,&f.chat_root,&f.chat,&f.request_id,
            json!({"text":f.request.owner_prompt,"attachments":[upload]}),f.request.prompt_occurred_at_ms).unwrap();
        attachments.publish(&f.request_id,&upload).unwrap();
        let first=crate::native_chat_session::NativeFirstOwnerMessage {request_id:f.request_id.clone(),text:f.request.owner_prompt.clone(),
            received_at_ms:f.request.prompt_occurred_at_ms,owner_iana_zone:f.request.owner_iana_zone.clone(),durable_authorized:false};
        claim_initial_before_bootstrap(&queue_path,&f.chat_root,&f.chat,&f.request_id,&first).unwrap();
        let receipt=f.initialize(false).unwrap();inbox(&f).acknowledge_initial(&f.request_id,&receipt).unwrap();
        let message=receipt.start.start.goal.source_message_id;
        let page=json!({"messages":[{"id":message,"role":"user","text":first.text}]});
        let state=f.chat_root.ancestors().nth(3).unwrap().to_path_buf();
        let destination=state.join("destination-workspace");private_fs::create_directory(&destination).unwrap();
        let mut chat=f.chat.clone();chat.host_id="H2".into();
        if let ChatTarget::General {working_directory,..}=&mut chat.target {*working_directory=destination;}
        assert!(project_attachment_history(&f.chat_root,&chat,&mut page.clone()).is_err(),"a changed host/root alone is not authority");
        let key=state.join("device-import-authority.key");std::io::Write::write_all(&mut private_fs::create_file(&key,false).unwrap(),&[8;32]).unwrap();
        let mut relocation=crate::service::DeviceRelocation {version:1,transfer_id:uuid::Uuid::new_v4().to_string(),
            manifest_sha256:Sha256Digest::hash(b"selected component fixture bundle"),source_state_root:state.clone(),owner_key:key,
            authentication:Sha256Digest::from_bytes([0;32]),source_chat:f.chat.clone(),destination_chat:chat.clone(),
            destination_state_root:state,imported_at_ms:1_800_000_000_100,destination_grant_id:local_ai_core::WorkspaceGrantId::new(),mode:"handoff".into()};
        relocation.publish(&f.chat_root).unwrap();
        let db=Connection::open_with_flags(f.chat_root.join("native-prompt-inbox.sqlite"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let original:String=db.query_row("SELECT payload FROM binding WHERE singleton=1",[],|r|r.get(0)).unwrap();
        let mut observed=page.clone();project_attachment_history(&f.chat_root,&chat,&mut observed).unwrap();
        assert_eq!(observed["messages"][0]["attachments"][0],serde_json::to_value(uploaded).unwrap());
        assert_eq!(db.query_row::<String,_,_>("SELECT payload FROM binding WHERE singleton=1",[],|r|r.get(0)).unwrap(),original);
        // A normal resume adopts only the mutable journal binding, preserving
        // source receipts. History must keep working after that existing path.
        drop(open_db(&f.chat_root,&ChatBinding::new(&chat).unwrap()).unwrap());
        let mut adopted=page.clone();project_attachment_history(&f.chat_root,&chat,&mut adopted).unwrap();
        assert_eq!(adopted,observed);
        assert_eq!(db.query_row::<String,_,_>("SELECT payload FROM device_binding_history",[],|r|r.get(0)).unwrap(),original);
        let mut foreign=chat.clone();foreign.host_id="unrelated-host".into();
        assert!(project_attachment_history(&f.chat_root,&foreign,&mut page.clone()).is_err());
        let mut tampered=serde_json::to_value(relocation).unwrap();tampered["source_chat"]["host_id"]=json!("forged-source");
        std::fs::write(f.chat_root.join("device-relocation.json"),serde_json::to_vec(&tampered).unwrap()).unwrap();
        assert!(project_attachment_history(&f.chat_root,&chat,&mut page.clone()).is_err(),"invalid signed relocation must not degrade to unverified aliasing");
    }
    #[test]
    fn published_inputs_bind_initial_and_edited_followup_without_rewriting_owner_text() {
        let mut f=fixture();
        let queue_path=f.chat_root.join("owner-prompts.sqlite");
        let initial_upload=uuid::Uuid::new_v4().to_string();
        let later_upload=uuid::Uuid::new_v4().to_string();
        let mut store=crate::native_attachments::AttachmentStore::open(&f.chat_root,&f.chat).unwrap();
        let first_receipt=store.save(&initial_upload,"input.txt",5,&mut &b"first"[..]).unwrap();
        store.save(&later_upload,"later.txt",5,&mut &b"later"[..]).unwrap();
        enqueue_received(&queue_path,&f.chat_root,&f.chat,&f.request_id,
            json!({"text":f.request.owner_prompt,"attachments":[initial_upload]}),f.request.prompt_occurred_at_ms).unwrap();
        let first=crate::native_chat_session::NativeFirstOwnerMessage{request_id:f.request_id.clone(),
            text:f.request.owner_prompt.clone(),received_at_ms:f.request.prompt_occurred_at_ms,
            owner_iana_zone:f.request.owner_iana_zone.clone(),durable_authorized:false};
        assert!(matches!(claim_initial_before_bootstrap(&queue_path,&f.chat_root,&f.chat,&f.request_id,&first),Err(PromptInboxError::AttachmentsNotReady)));
        assert_eq!(f.message_count(),0);
        store.publish(&f.request_id,&initial_upload).unwrap();
        claim_initial_before_bootstrap(&queue_path,&f.chat_root,&f.chat,&f.request_id,&first).unwrap();
        let receipt=f.initialize(false).unwrap();
        inbox(&f).acknowledge_initial(&f.request_id,&receipt).unwrap();
        let first_message=receipt.start.start.goal.source_message_id;
        let first_items=inbox(&f).attachment_context_items().unwrap();
        assert_eq!(first_items.len(),1);
        let manifest:Value=serde_json::from_str(&first_items[0].content).unwrap();
        assert_eq!(manifest["attachments"][0],serde_json::to_value(&first_receipt).unwrap());
        assert_eq!(manifest["owner_request_id"],f.request_id);
        assert!(!first_items[0].content.contains(&later_upload));
        let request=uuid::Uuid::new_v4().to_string();
        enqueue_received(&queue_path,&f.chat_root,&f.chat,&request,
            json!({"text":"Read next Ω","attachments":[later_upload]}),1_800_000_000_005).unwrap();
        // A receipt pinned to another prompt cannot authorize this queue item.
        store.publish(&uuid::Uuid::new_v4().to_string(),&later_upload).unwrap();
        assert!(matches!(inbox(&f).poll_boundary(),Err(PromptInboxError::AttachmentsNotReady)));
        assert_eq!(inbox(&f).attachment_context_items().unwrap(),first_items);
        store.publish(&request,&later_upload).unwrap();
        queue(&queue_path,json!({"action":"edit","chat_id":f.chat.id,"id":request,"revision":1,"text":"  Read next Ω\n"})).unwrap();
        let selected=inbox(&f).poll_boundary().unwrap().unwrap();
        assert_eq!(selected.attachments,vec![later_upload.clone()]);
        assert_eq!(selected.request.owner_prompt,"  Read next Ω\n");
        let receipt=f.platform.as_mut().unwrap().ingest_owner_followup(&selected.request).unwrap();
        inbox(&f).acknowledge_admitted(&selected,&receipt).unwrap();
        let later_message=receipt.followup.message_id;
        let items=inbox(&f).attachment_context_items().unwrap();
        assert_eq!(items.len(),2);assert_eq!(items[0],first_items[0]);
        assert!(items[1].content.contains(&later_upload));
        assert_eq!(f.message_count(),2);
        f.reopen();
        assert_eq!(inbox(&f).attachment_context_items().unwrap(),items);
        assert_eq!(inbox(&f).latest_unanswered().unwrap().unwrap().prepared,selected);
        let mut page=json!({"messages":[{"id":first_message,"role":"user","text":first.text},
            {"id":later_message,"role":"user","text":selected.request.owner_prompt},
            {"id":uuid::Uuid::new_v4(),"role":"user","text":first.text},
            {"id":uuid::Uuid::new_v4(),"role":"assistant","text":"No attachment"}]});
        project_attachment_history(&f.chat_root,&f.chat,&mut page).unwrap();
        assert_eq!(page["messages"][0]["attachments"][0]["id"],initial_upload);
        assert_eq!(page["messages"][1]["attachments"][0]["id"],later_upload);
        assert!(page["messages"][2].get("attachments").is_none());
        assert!(page["messages"][3].get("attachments").is_none());
        let mut foreign=f.chat.clone();foreign.id=uuid::Uuid::new_v4().to_string();
        assert!(project_attachment_history(&f.chat_root,&foreign,&mut page).is_err());
        let mut changed=page.clone();changed["messages"][0]["text"]=json!("Changed history text");
        assert!(project_attachment_history(&f.chat_root,&f.chat,&mut changed).is_err());
        // Published input tampering is detected before another model turn.
        std::fs::write(f.chat_root.join("owner-inputs").join(&first_receipt.path),b"other").unwrap();
        assert!(matches!(inbox(&f).attachment_context_items(),Err(PromptInboxError::AttachmentsNotReady)));
        assert!(!f.source.join("TASK.md").exists());
    }
    fn add(f: &Fixture, id: &str, text: &str, at: i64) -> Value {
        enqueue_received(
            &f.chat_root.join("owner-prompts.sqlite"),
            &f.chat_root,
            &f.chat,
            id,
            json!({"text":text,"thinking_effort":"high","attachments":[]}),
            at,
        )
        .unwrap()
    }
    fn retain(f: &Fixture, label: &str, receipts: Value) {
        let Some(base) = std::env::var_os("LOCAL_AI_NATIVE_PROMPT_TEST_EVIDENCE") else {
            return;
        };
        let target = PathBuf::from(base).join(format!("{}-{}", label, uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(
            target.join("receipts.json"),
            serde_json::to_vec_pretty(&receipts).unwrap(),
        )
        .unwrap();
        for name in ["native-prompt-inbox.sqlite", "owner-prompts.sqlite"] {
            let db = Connection::open(f.chat_root.join(name)).unwrap();
            db.execute("VACUUM INTO ?", [target.join(name).to_str().unwrap()])
                .unwrap();
        }
        let db = Connection::open_with_flags(
            &f.platform().layout().memory,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        db.execute(
            "VACUUM INTO ?",
            [target.join("core-memory.sqlite").to_str().unwrap()],
        )
        .unwrap();
    }

    #[test]
    fn fifo_acceptance_revision_and_core_crash_windows_preserve_one_owner_message() {
        let mut f = fixture();
        f.initialize(false).unwrap();
        let id = uuid::Uuid::new_v4().to_string();
        add(&f, &id, "old queued text", 1_800_000_000_003);
        // A network retry does not replace the original owner arrival clock.
        add(&f, &id, "old queued text", 1_800_000_000_090);
        queue(&f.chat_root.join("owner-prompts.sqlite"),json!({"action":"edit","chat_id":f.chat.id,"id":id,"revision":1,"text":"New Ω owner question"})).unwrap();
        let selected = inbox(&f).poll_boundary().unwrap().unwrap();
        assert_eq!(selected.revision, 2);
        assert_eq!(selected.request.owner_prompt, "New Ω owner question");
        assert_eq!(selected.request.received_at_ms, 1_800_000_000_003);
        assert!(selected.request.idempotency_key.is_v7());
        // Crash after claim/mapping, before Core admission.
        assert_eq!(inbox(&f).poll_boundary().unwrap(), Some(selected.clone()));
        let receipt = f
            .platform
            .as_mut()
            .unwrap()
            .ingest_owner_followup(&selected.request)
            .unwrap();
        assert_eq!(f.message_count(), 2);
        // Crash after actual Core admission, before submitted acknowledgement.
        f.reopen();
        let replay = inbox(&f).poll_boundary().unwrap().unwrap();
        let same = f
            .platform
            .as_mut()
            .unwrap()
            .ingest_owner_followup(&replay.request)
            .unwrap();
        assert_eq!(receipt, same);
        assert_eq!(f.message_count(), 2);
        // Crash after durable admission receipt, before FIFO Submitted.
        let saved = inbox(&f).retain_admission(&replay, &same).unwrap();
        assert_eq!(inbox(&f).latest_unanswered().unwrap(), Some(saved.clone()));
        let admitted = inbox(&f).acknowledge_admitted(&replay, &same).unwrap();
        assert_eq!(admitted, saved);
        assert!(inbox(&f).poll_boundary().unwrap().is_none());
        assert_eq!(
            inbox(&f).acknowledge_admitted(&replay, &same).unwrap(),
            saved
        );
        assert_eq!(
            admitted.context_item().stable_id,
            "retained-owner-followup-selection"
        );
        assert_eq!(
            serde_json::from_str::<Sha256Digest>(&admitted.context_item().content).unwrap(),
            receipt.evidence_sha256
        );
        assert_eq!(
            f.platform()
                .memory()
                .message(receipt.followup.message_id)
                .unwrap()
                .content,
            "New Ω owner question"
        );
        assert!(!f.source.join("TASK.md").exists());
        retain(
            &f,
            "fifo-core-crashes",
            json!({"prepared":selected,"receipt":receipt,"admitted":admitted,"messages":f.message_count()}),
        );
    }

    #[test]
    fn removed_revisions_and_attachment_or_legacy_not_ready_never_discard_or_claim() {
        let mut f = fixture();
        f.initialize(false).unwrap();
        let id = uuid::Uuid::new_v4().to_string();
        add(&f, &id, "remove me", 1_800_000_000_004);
        let path = f.chat_root.join("owner-prompts.sqlite");
        assert!(
            queue(
                &path,
                json!({"action":"remove","chat_id":f.chat.id,"id":id,"revision":9})
            )
            .is_err()
        );
        queue(
            &path,
            json!({"action":"remove","chat_id":f.chat.id,"id":id,"revision":1}),
        )
        .unwrap();
        assert!(inbox(&f).poll_boundary().unwrap().is_none());
        let attachment = uuid::Uuid::new_v4().to_string();
        let id = uuid::Uuid::new_v4().to_string();
        enqueue_received(
            &path,
            &f.chat_root,
            &f.chat,
            &id,
            json!({"text":"Read attached document","attachments":[attachment]}),
            1_800_000_000_005,
        )
        .unwrap();
        assert!(matches!(
            inbox(&f).poll_boundary(),
            Err(PromptInboxError::AttachmentsNotReady)
        ));
        let pending = queue(&path, json!({"action":"list","chat_id":f.chat.id})).unwrap();
        assert_eq!(pending["items"][0]["state"], "queued");
        assert_eq!(pending["items"][0]["prompt"]["attachments"][0], attachment);
        queue(
            &path,
            json!({"action":"remove","chat_id":f.chat.id,"id":id,"revision":1}),
        )
        .unwrap();
        let legacy = uuid::Uuid::new_v4().to_string();
        queue(&path,json!({"action":"add","chat_id":f.chat.id,"id":legacy,"prompt":{"text":"Legacy without acceptance"}})).unwrap();
        assert!(matches!(
            inbox(&f).poll_boundary(),
            Err(PromptInboxError::MissingAcceptance)
        ));
        assert_eq!(
            queue(&path, json!({"action":"list","chat_id":f.chat.id})).unwrap()["items"][0]["state"],
            "queued"
        );
        assert_eq!(f.message_count(), 1);
        retain(
            &f,
            "attachment-legacy-notready",
            json!({"pending":pending,"legacy":legacy,"messages":f.message_count()}),
        );
    }

    #[test]
    fn selected_chat_core_task_and_owner_memory_do_not_cross_between_two_libraries() {
        let mut a = fixture();
        a.initialize(false).unwrap();
        let mut b = fixture();
        b.initialize(false).unwrap();
        let id = uuid::Uuid::new_v4().to_string();
        add(&a, &id, "Only A sees this owner fact", 1_800_000_000_006);
        let prepared = inbox(&a).poll_boundary().unwrap().unwrap();
        let receipt = a
            .platform
            .as_mut()
            .unwrap()
            .ingest_owner_followup(&prepared.request)
            .unwrap();
        assert!(inbox(&b).acknowledge_admitted(&prepared, &receipt).is_err());
        assert!(
            NativePromptInbox::open(
                &a.chat_root.join("owner-prompts.sqlite"),
                &a.chat_root,
                &b.chat,
                b.request.task_id,
                "America/Phoenix",
                b.request.session_started_at_ms
            )
            .is_err()
        );
        assert!(
            NativePromptInbox::open(
                &a.chat_root.join("owner-prompts.sqlite"),
                &a.chat_root,
                &a.chat,
                b.request.task_id,
                "America/Phoenix",
                a.request.session_started_at_ms
            )
            .is_err()
        );
        let mut changed = a.chat.clone();
        changed.host_id = "another-execution-host".into();
        assert!(
            NativePromptInbox::open(
                &a.chat_root.join("owner-prompts.sqlite"),
                &a.chat_root,
                &changed,
                a.request.task_id,
                "America/Phoenix",
                a.request.session_started_at_ms
            )
            .is_err()
        );
        let admitted = inbox(&a).acknowledge_admitted(&prepared, &receipt).unwrap();
        assert_eq!(a.message_count(), 2);
        assert_eq!(b.message_count(), 1);
        assert!(inbox(&b).latest_unanswered().unwrap().is_none());
        assert!(
            b.platform()
                .memory()
                .message(receipt.followup.message_id)
                .is_err()
        );
        retain(
            &a,
            "selected-chat-isolation",
            json!({"admitted":admitted,"other_conversation_id":b.chat.conversation_id,"other_message_count":b.message_count()}),
        );
    }

    #[test]
    fn initial_fifo_delivery_is_excluded_and_only_settled_non_tool_answers_clear_selection() {
        use local_ai_core::*;
        let mut f = fixture();
        let path = f.chat_root.join("owner-prompts.sqlite");
        enqueue_received(
            &path,
            &f.chat_root,
            &f.chat,
            &f.request_id,
            json!({"text":f.request.owner_prompt}),
            1_800_000_000_001,
        )
        .unwrap();
        let initial = f.initialize(false).unwrap();
        inbox(&f)
            .acknowledge_initial(&f.request_id, &initial)
            .unwrap();
        inbox(&f)
            .acknowledge_initial(&f.request_id, &initial)
            .unwrap();
        assert!(inbox(&f).poll_boundary().unwrap().is_none());
        assert_eq!(f.message_count(), 1);
        let first = uuid::Uuid::new_v4().to_string();
        add(&f, &first, "First extra question", 1_800_000_000_010);
        let p = inbox(&f).poll_boundary().unwrap().unwrap();
        let r = f
            .platform
            .as_mut()
            .unwrap()
            .ingest_owner_followup(&p.request)
            .unwrap();
        let earlier = inbox(&f).acknowledge_admitted(&p, &r).unwrap();
        let second = uuid::Uuid::new_v4().to_string();
        add(&f, &second, "Newest extra question", 1_800_000_000_011);
        let p = inbox(&f).poll_boundary().unwrap().unwrap();
        let r = f
            .platform
            .as_mut()
            .unwrap()
            .ingest_owner_followup(&p.request)
            .unwrap();
        let newest = inbox(&f).acknowledge_admitted(&p, &r).unwrap();
        assert_ne!(
            earlier.prepared.request.idempotency_key,
            newest.prepared.request.idempotency_key
        );
        assert_eq!(inbox(&f).latest_unanswered().unwrap(), Some(newest.clone()));
        let mut response = ModelResponse {
            request_id: MessageId::new(),
            model: ModelIdentity {
                model: "inbox-contract-fixture".into(),
                model_revision: "fixture".into(),
                artifact_sha256: Sha256Digest::hash(b"no-model-fixture"),
                quantization: "fixture".into(),
                runtime: "fixture".into(),
                runtime_revision: "fixture".into(),
                hardware_profile: "cpu-fixture".into(),
                inference_mode: InferenceMode::Resident,
                locality: Locality::SameProcess,
                egress_policy: EgressPolicy::Offline,
                multimodal_enabled: false,
            },
            message: ModelMessage {
                role: ModelRole::Assistant,
                content: vec![ContentPart::Text("Answer for newest question".into())],
                reasoning_content: None,
                tool_calls: Vec::new(),
            },
            usage: TokenUsage {
                input_tokens: 1,
                output_tokens: 1,
            },
            finish_reason: FinishReason::OutputLimit,
            incomplete_tool_calls: Vec::new(),
            retained_reasoning_sha256: None,
        };
        let turn = ModelTurnId::new();
        assert!(inbox(&f).mark_answered(&newest, turn, &response).is_err());
        response.finish_reason = FinishReason::Stop;
        inbox(&f).mark_answered(&newest, turn, &response).unwrap();
        inbox(&f).mark_answered(&newest, turn, &response).unwrap();
        assert!(inbox(&f).latest_unanswered().unwrap().is_none());
        assert!(
            inbox(&f)
                .mark_answered(&newest, ModelTurnId::new(), &response)
                .is_err()
        );
        f.reopen();
        assert!(inbox(&f).latest_unanswered().unwrap().is_none());
        assert_eq!(f.message_count(), 3);
        assert!(!f.source.join("TASK.md").exists());
        retain(
            &f,
            "initial-exclusion-answered",
            json!({"initial":initial,"earlier":earlier,"newest":newest,"settled_fixture_response":response,"turn":turn,"messages":f.message_count()}),
        );
    }
}
pub type Result<T> = std::result::Result<T, PromptInboxError>;

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ChatBinding {
    chat_id: String,
    conversation_id: ConversationId,
    host_id: String,
    agent_id: String,
    target: ChatTarget,
}
fn imported_source_binding(chat_root:&Path,current:&ChatBinding)->Result<ChatBinding>{
    let state=chat_root.ancestors().nth(3).ok_or(PromptInboxError::Binding)?;
    if let Some(relocation)=crate::service::read_device_relocation(chat_root,state)? {
        if ChatBinding::new(&relocation.destination_chat)?!=*current{return Err(PromptInboxError::Binding)}
        return ChatBinding::new(&relocation.source_chat);
    }
    Ok(current.clone())
}
impl ChatBinding {
    fn new(chat: &ChatRecord) -> Result<Self> {
        canonical_uuid(&chat.id)?;
        if chat.state != RecordState::Active {
            return Err(PromptInboxError::Binding);
        }
        Ok(Self {
            chat_id: chat.id.clone(),
            conversation_id: chat.conversation_id,
            host_id: chat.host_id.clone(),
            agent_id: chat.agent_id.clone(),
            target: chat.target.clone(),
        })
    }

    fn published_attachments(&self, root: &Path, request: &str, ids: &[String]) -> Result<Vec<crate::native_attachments::UploadReceipt>> {
        if ids.is_empty() { return Ok(Vec::new()); }
        // Missing legacy uploads stay unclaimed. Do not manufacture a resolver
        // database merely because an untrusted/stale queue names attachment IDs.
        if !root.join("attachment-uploads/uploads.sqlite").try_exists()? {
            return Err(PromptInboxError::AttachmentsNotReady);
        }
        let store = crate::native_attachments::AttachmentStore::open_bound(root,
            &self.host_id, &self.chat_id, self.conversation_id, &self.target)
            .map_err(|_| PromptInboxError::AttachmentsNotReady)?;
        store.published_for(request, ids).map_err(|_| PromptInboxError::AttachmentsNotReady)
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptedPrompt {
    pub text: String,
    #[serde(default)]
    pub thinking_effort: Option<String>,
    #[serde(default)]
    pub attachments: Vec<String>,
}
type Prompt = AcceptedPrompt;

/// Original authenticated acceptance, independent of later editable FIFO text.
/// `durable_authorized` is first-message intent only; follow-up admission never
/// creates or authorizes a goal from this flag.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptedOwnerPrompt {
    pub client_request_id: String,
    pub accepted_at_ms: i64,
    pub prompt: AcceptedPrompt,
    pub durable_authorized: bool,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Claimed {
    id: String,
    chat_id: String,
    revision: i64,
    state: String,
    prompt: Prompt,
}

/// Immutable v4-client-ID to v7-Core-request mapping, saved before Core effects.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedFollowup {
    pub client_request_id: String,
    pub revision: i64,
    pub request: OwnerFollowupRequest,
    pub thinking_effort: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<String>,
}
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdmittedFollowup {
    pub prepared: PreparedFollowup,
    #[serde(deserialize_with = "deserialize_followup_receipt")]
    pub receipt: OwnerFollowupReceipt,
}
// Core deliberately exposes its receipt as Serialize-only. This local DTO
// reads the exact retained wire record; it grants no authority. Verify its
// request/hash/size before use, and Core independently verifies the selection
// against its evidence and owner-message journal when compiling context.
fn deserialize_followup_receipt<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<OwnerFollowupReceipt, D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Retained {
        followup: local_ai_tools::OwnerFollowup,
        evidence_sha256: Sha256Digest,
        evidence_bytes: u64,
    }
    let retained = Retained::deserialize(deserializer)?;
    let bytes = serde_json::to_vec(&retained.followup).map_err(serde::de::Error::custom)?;
    if retained.evidence_sha256 != Sha256Digest::hash(&bytes)
        || retained.evidence_bytes != bytes.len() as u64
    {
        return Err(serde::de::Error::custom(
            "Retained owner receipt hash or size changed",
        ));
    }
    Ok(OwnerFollowupReceipt {
        followup: retained.followup,
        evidence_sha256: retained.evidence_sha256,
        evidence_bytes: retained.evidence_bytes,
    })
}
impl AdmittedFollowup {
    /// The existing controller verifies this digest against actual owner
    /// message, conversation, task, branch and current plan before rendering.
    pub fn context_item(&self) -> ContextItem {
        ContextItem::new(
            "retained-owner-followup-selection",
            ContextItemClass::CurrentEvidence,
            serde_json::to_string(&self.receipt.evidence_sha256).expect("digest serialization"),
            vec![format!(
                "native-owner-followup:{}",
                self.receipt.evidence_sha256
            )],
        )
    }
}

fn canonical_uuid(id: &str) -> Result<()> {
    let value = uuid::Uuid::parse_str(id).map_err(|_| PromptInboxError::Binding)?;
    if value.to_string() != id {
        return Err(PromptInboxError::Binding);
    }
    Ok(())
}

#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct AttachmentDelivery {
    owner_text_sha256:Sha256Digest,
    receipts:Vec<crate::native_attachments::UploadReceipt>,
}
fn retain_attachment_delivery(tx:&rusqlite::Transaction<'_>,message:local_ai_core::MessageId,request:&str,text:&str,receipts:&[crate::native_attachments::UploadReceipt])->Result<()> {
    if receipts.is_empty(){return Ok(());}
    let payload=serde_json::to_string(&AttachmentDelivery{owner_text_sha256:Sha256Digest::hash(text.as_bytes()),receipts:receipts.to_vec()})?;
    let old:Option<(String,String)>=tx.query_row("SELECT request,payload FROM attachment_deliveries WHERE message=?",[message.to_string()],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    if old.as_ref().is_some_and(|(id,body)|id!=request||body!=&payload){return Err(PromptInboxError::Binding);}
    if old.is_none(){tx.execute("INSERT INTO attachment_deliveries VALUES(?,?,?)",params![message.to_string(),request,payload])?;}
    Ok(())
}

/// Read-only, indexed projection for the already verified Core history page.
/// This never opens a model/queue or scans an entire long chat. Old chats with
/// no attachment journal keep their original history unchanged.
pub fn project_attachment_history(chat_root:&Path,chat:&ChatRecord,page:&mut Value)->Result<()> {
    let path=chat_root.join("native-prompt-inbox.sqlite");
    if !path.try_exists()?{return Ok(());}
    // Imported journals retain their original immutable host/target binding.
    // Accept it only through the same signed relocation used by owner intake;
    // never rewrite historic receipts or fall back after an invalid signature.
    let binding=ChatBinding::new(chat)?;
    let source_binding=imported_source_binding(chat_root,&binding)?;
    let root=Root::open(chat_root).map_err(io::Error::other)?;
    if root.path().file_name().and_then(|n|n.to_str())!=Some(chat.conversation_id.to_string().as_str()) {return Err(PromptInboxError::Binding);}
    let (_,state)=root.open_read("native-prompt-inbox.sqlite").map_err(io::Error::other)?;
    if state.links!=1 || !private_fs::is_owner_private(&path)?{return Err(PromptInboxError::Binding);}
    let db=Connection::open_with_flags(&path,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.busy_timeout(std::time::Duration::from_secs(5))?;
    let retained:String=db.query_row("SELECT payload FROM binding WHERE singleton=1",[],|r|r.get(0))?;
    let retained:ChatBinding=serde_json::from_str(&retained)?;
    if retained!=binding&&retained!=source_binding{return Err(PromptInboxError::Binding);}
    let exists:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='attachment_deliveries')",[],|r|r.get(0))?;
    if !exists{return Ok(());}
    let messages=page["messages"].as_array_mut().ok_or(PromptInboxError::Binding)?;
    if messages.len()>150{return Err(PromptInboxError::Binding);}
    for row in messages {
        if row["role"]!="user"{continue;}
        let id=row["id"].as_str().ok_or(PromptInboxError::Binding)?;
        let raw:Option<String>=db.query_row("SELECT payload FROM attachment_deliveries WHERE message=?",[id],|r|r.get(0)).optional()?;
        if let Some(raw)=raw {
            let delivery:AttachmentDelivery=serde_json::from_str(&raw)?;
            if delivery.receipts.len()>crate::native_attachments::MAX_CHAT_FILES
                || row["text"].as_str().is_none_or(|text|Sha256Digest::hash(text.as_bytes())!=delivery.owner_text_sha256){return Err(PromptInboxError::Binding);}
            row["attachments"]=serde_json::to_value(delivery.receipts)?;
        }
    }
    Ok(())
}
fn open_db(chat_root: &Path, chat: &ChatBinding) -> Result<Connection> {
    if chat_root.file_name().and_then(|n| n.to_str())
        != Some(chat.conversation_id.to_string().as_str())
        || !private_fs::is_owner_private(chat_root)?
    {
        return Err(PromptInboxError::Binding);
    }
    let root = Root::open(chat_root).map_err(io::Error::other)?;
    let path = root.path().join("native-prompt-inbox.sqlite");
    if !path.exists() {
        match private_fs::create_file(&path, false) {
            Ok(file) => file.sync_all()?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        private_fs::sync_directory(root.path())?;
    }
    let (_, state) = root
        .open_read("native-prompt-inbox.sqlite")
        .map_err(io::Error::other)?;
    if state.links != 1 || !private_fs::is_owner_private(&path)? {
        return Err(PromptInboxError::Binding);
    }
    let mut db = Connection::open(&path)?;
    db.busy_timeout(std::time::Duration::from_secs(5))?;
    db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS binding(singleton INTEGER PRIMARY KEY CHECK(singleton=1), payload TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS task_binding(singleton INTEGER PRIMARY KEY CHECK(singleton=1),payload TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS initial_delivery(singleton INTEGER PRIMARY KEY CHECK(singleton=1),payload TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS attachment_deliveries(message TEXT PRIMARY KEY,request TEXT UNIQUE NOT NULL,payload TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS accepted(id TEXT PRIMARY KEY, received_ms INTEGER NOT NULL, original_prompt TEXT NOT NULL,durable_authorized INTEGER NOT NULL DEFAULT 0 CHECK(durable_authorized IN (0,1)));
        CREATE TABLE IF NOT EXISTS prepared(seq INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT UNIQUE NOT NULL,revision INTEGER NOT NULL,payload TEXT NOT NULL,admitted TEXT,answered TEXT);")?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let columns = {
        let mut statement = tx.prepare("PRAGMA table_info(accepted)")?;
        statement
            .query_map([], |r| r.get::<_, String>(1))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    if !columns.iter().any(|name| name == "durable_authorized") {
        // Previously retained acceptances were ordinary. Migration must never
        // manufacture durable-goal authorization for an existing message.
        tx.execute_batch("ALTER TABLE accepted ADD COLUMN durable_authorized INTEGER NOT NULL DEFAULT 0 CHECK(durable_authorized IN (0,1))")?;
    }
    let binding = serde_json::to_string(chat)?;
    let old: Option<String> = tx
        .query_row("SELECT payload FROM binding WHERE singleton=1", [], |r| {
            r.get(0)
        })
        .optional()?;
    match old {
        Some(value) if value != binding => {
            let source=imported_source_binding(chat_root,chat)?;
            if serde_json::to_string(&source)?!=value{return Err(PromptInboxError::Binding)}
            tx.execute_batch("CREATE TABLE IF NOT EXISTS device_binding_history(payload TEXT PRIMARY KEY)")?;
            tx.execute("INSERT OR IGNORE INTO device_binding_history VALUES(?)",[&value])?;
            tx.execute("UPDATE binding SET payload=? WHERE singleton=1",[&binding])?;
        },
        Some(_) => {}
        None => {
            tx.execute("INSERT INTO binding VALUES(1,?)", [binding])?;
        }
    }
    tx.commit()?;
    Ok(db)
}
fn queue(path: &Path, request: Value) -> Result<Value> {
    crate::chat_queue::execute(path, &serde_json::to_vec(&request)?)
        .map_err(|e| PromptInboxError::Queue(e.to_string()))
}

/// Called by authenticated owner ingress at HTTP acceptance time. A crash
/// before/after Add is retried with the same client ID and original timestamp.
/// Editing/removing still uses chat_queue's exact revision checks.
pub fn enqueue_received(
    queue_db: &Path,
    chat_root: &Path,
    chat: &ChatRecord,
    client_request_id: &str,
    prompt: Value,
    received_at_ms: i64,
) -> Result<Value> {
    enqueue_owner_received(
        queue_db,
        chat_root,
        chat,
        client_request_id,
        prompt,
        received_at_ms,
        false,
    )
}

/// Authenticated owner ingress, including explicit initial durable intent.
/// Repeating an ID cannot change either its original prompt or authorization.
pub fn enqueue_owner_received(
    queue_db: &Path,
    chat_root: &Path,
    chat: &ChatRecord,
    client_request_id: &str,
    prompt: Value,
    received_at_ms: i64,
    durable_authorized: bool,
) -> Result<Value> {
    canonical_uuid(client_request_id)?;
    let parsed: Prompt = serde_json::from_value(prompt.clone())?;
    if received_at_ms < 0 {
        return Err(PromptInboxError::Binding);
    }
    validate_prompt(&parsed)?;
    let binding = ChatBinding::new(chat)?;
    let mut db = open_db(chat_root, &binding)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let payload = serde_json::to_string(&parsed)?;
    let old: Option<(String, i64)> = tx
        .query_row(
            "SELECT original_prompt,durable_authorized FROM accepted WHERE id=?",
            [client_request_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match old {
        Some((old, intent)) if old != payload || intent != i64::from(durable_authorized) => {
            return Err(PromptInboxError::Binding);
        }
        Some(_) => {}
        None => {
            if durable_authorized && tx.query_row("SELECT EXISTS(SELECT 1 FROM initial_delivery UNION ALL SELECT 1 FROM prepared)",[],|r|r.get::<_,bool>(0))? {
                return Err(PromptInboxError::Binding);
            }
            tx.execute(
                "INSERT INTO accepted(id,received_ms,original_prompt,durable_authorized) VALUES(?,?,?,?)",
                params![client_request_id, received_at_ms, payload, durable_authorized],
            )?;
        }
    }
    tx.commit()?;
    queue(
        queue_db,
        json!({"action":"add","chat_id":chat.id,"id":client_request_id,"prompt":prompt}),
    )
}

fn validate_prompt(parsed: &AcceptedPrompt) -> Result<()> {
    if parsed.text.contains('\0')
        || parsed.text.trim().is_empty()
        || parsed.text.len() > 32000
        || parsed.attachments.len() > 32
        || parsed
            .thinking_effort
            .as_deref()
            .is_some_and(|s| !matches!(s, "medium" | "high" | "xhigh" | "max"))
    {
        return Err(PromptInboxError::Binding);
    }
    let mut ids = std::collections::HashSet::new();
    for id in &parsed.attachments {
        canonical_uuid(id)?;
        if !ids.insert(id) {
            return Err(PromptInboxError::Binding);
        }
    }
    Ok(())
}

/// Exact original acceptance. No queue edit, wall-clock change or retry can
/// rewrite this record. Absence is explicit rather than an inferred timestamp.
pub fn accepted_owner_prompt(
    chat_root: &Path,
    chat: &ChatRecord,
    client_request_id: &str,
) -> Result<Option<AcceptedOwnerPrompt>> {
    canonical_uuid(client_request_id)?;
    let db = open_db(chat_root, &ChatBinding::new(chat)?)?;
    let row: Option<(i64, String, i64)> = db
        .query_row(
            "SELECT received_ms,original_prompt,durable_authorized FROM accepted WHERE id=?",
            [client_request_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    row.map(|(accepted_at_ms, prompt, intent)| {
        if accepted_at_ms < 0 || !matches!(intent, 0 | 1) {
            return Err(PromptInboxError::Binding);
        }
        let prompt: AcceptedPrompt = serde_json::from_str(&prompt)?;
        validate_prompt(&prompt)?;
        Ok(AcceptedOwnerPrompt {
            client_request_id: client_request_id.into(),
            accepted_at_ms,
            prompt,
            durable_authorized: intent == 1,
        })
    })
    .transpose()
}

/// First actual queued/claimed/submitted message in queue sequence order.
/// Canceled records and acceptance-only interrupted Adds cannot become the
/// initial owner request. An edited first prompt needs explicit handling; it
/// cannot silently acquire the immutable original message's authorization.
pub fn first_eligible_owner_prompt(
    queue_db: &Path,
    chat_root: &Path,
    chat: &ChatRecord,
) -> Result<Option<AcceptedOwnerPrompt>> {
    let binding = ChatBinding::new(chat)?;
    drop(open_db(chat_root, &binding)?);
    if !queue_db.exists() {
        return Ok(None);
    }
    let parent = Root::open(queue_db.parent().ok_or(PromptInboxError::Binding)?)
        .map_err(io::Error::other)?;
    let name = queue_db
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(PromptInboxError::Binding)?;
    let (_, metadata) = parent.open_read(name).map_err(io::Error::other)?;
    if metadata.links != 1 || !private_fs::is_owner_private(queue_db)? {
        return Err(PromptInboxError::Binding);
    }
    let db = Connection::open_with_flags(queue_db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.busy_timeout(std::time::Duration::from_secs(5))?;
    let row:Option<(String,i64,String)>=db.query_row("SELECT id,revision,payload FROM prompts WHERE chat_id=? AND state IN ('queued','dispatching','submitted') ORDER BY seq LIMIT 1",[&chat.id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
    let Some((id, revision, payload)) = row else {
        return Ok(None);
    };
    let accepted =
        accepted_owner_prompt(chat_root, chat, &id)?.ok_or(PromptInboxError::MissingAcceptance)?;
    let queued: AcceptedPrompt = serde_json::from_str(&payload)?;
    if revision != 1 || accepted.prompt != queued {
        return Err(PromptInboxError::Binding);
    }
    Ok(Some(accepted))
}

/// Claim the immutable initial owner message before any Core bootstrap effect.
/// The queue transaction and UI edit/remove operations use the same database
/// lock, so cancellation either wins before this claim or is rejected after it.
pub fn claim_initial_before_bootstrap(
    queue_db: &Path,
    chat_root: &Path,
    chat: &ChatRecord,
    client_request_id: &str,
    first: &crate::native_chat_session::NativeFirstOwnerMessage,
) -> Result<()> {
    let accepted = accepted_owner_prompt(chat_root, chat, client_request_id)?
        .ok_or(PromptInboxError::MissingAcceptance)?;
    if first.request_id != client_request_id
        || first.text != accepted.prompt.text
        || first.received_at_ms != accepted.accepted_at_ms
        || first.durable_authorized != accepted.durable_authorized
    {
        return Err(PromptInboxError::Binding);
    }
    ChatBinding::new(chat)?.published_attachments(chat_root, client_request_id, &accepted.prompt.attachments)?;
    // Read this before the queue transaction: initial acknowledgement uses
    // journal-before-queue order, so this path must not invert those locks.
    let journal = open_db(chat_root, &ChatBinding::new(chat)?)?;
    let retained_initial: Option<String> = journal
        .query_row(
            "SELECT payload FROM initial_delivery WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    drop(journal);
    let parent = Root::open(queue_db.parent().ok_or(PromptInboxError::Binding)?)
        .map_err(io::Error::other)?;
    let name = queue_db
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or(PromptInboxError::Binding)?;
    let (_, state) = parent.open_read(name).map_err(io::Error::other)?;
    if state.links != 1 || !private_fs::is_owner_private(queue_db)? {
        return Err(PromptInboxError::Binding);
    }
    let mut db =
        Connection::open_with_flags(queue_db, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    db.busy_timeout(std::time::Duration::from_secs(5))?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let (revision, state, payload): (i64, String, String) = tx.query_row(
        "SELECT revision,state,payload FROM prompts WHERE chat_id=? AND id=?",
        params![chat.id, client_request_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    if revision != 1 || serde_json::from_str::<Prompt>(&payload)? != accepted.prompt {
        return Err(PromptInboxError::Binding);
    }
    match state.as_str() {
        "queued" | "dispatching" => {
            let head:String=tx.query_row("SELECT id FROM prompts WHERE chat_id=? AND state IN ('queued','dispatching') ORDER BY seq LIMIT 1",[&chat.id],|r|r.get(0))?;
            if head != client_request_id {
                return Err(PromptInboxError::Binding);
            }
            tx.execute("UPDATE prompts SET state='dispatching' WHERE chat_id=? AND id=? AND revision=1 AND state='queued'",params![chat.id,client_request_id])?;
        }
        "submitted" => {
            // A bare Submitted row is not proof of Core intake. Re-adopt only
            // this exact chat's real, settled initial receipt and intent.
            let payload = retained_initial.ok_or(PromptInboxError::Binding)?;
            let receipt: crate::native_owner_intake::NativeOwnerIntakeReceipt =
                serde_json::from_str(&payload)?;
            let root = Root::open(chat_root).map_err(io::Error::other)?;
            let read = |name: &str| -> Result<Vec<u8>> {
                let (file, state) = root.open_read(name).map_err(io::Error::other)?;
                if state.links != 1 || !private_fs::is_owner_private(&root.path().join(name))? {
                    return Err(PromptInboxError::Binding);
                }
                let mut bytes = Vec::new();
                file.take(1_048_577).read_to_end(&mut bytes)?;
                if bytes.len() > 1_048_576 {
                    return Err(PromptInboxError::Binding);
                }
                Ok(bytes)
            };
            let settled: crate::native_owner_intake::NativeOwnerIntakeReceipt =
                serde_json::from_slice(&read("native-owner-intake-settled.json")?)?;
            let intent_bytes = read("native-owner-intake.json")?;
            let intent: Value = serde_json::from_slice(&intent_bytes)?;
            let original_binding=imported_source_binding(chat_root,&ChatBinding::new(chat)?)?;
            if receipt != settled
                || receipt.request_id != client_request_id
                || receipt.chat_id != chat.id
                || receipt.owner_durable_authorized != accepted.durable_authorized
                || receipt.start.start.goal.conversation_id != chat.conversation_id
                || receipt.intent_sha256 != Sha256Digest::hash(&intent_bytes)
                || intent["execution_host_id"] != original_binding.host_id
                || intent["agent_id"] != original_binding.agent_id
                || intent["target"] != serde_json::to_value(&original_binding.target)?
                || intent["request"]["owner_prompt"] != first.text
                || intent["request"]["prompt_occurred_at_ms"] != first.received_at_ms
                || intent["request"]["owner_iana_zone"] != first.owner_iana_zone
            {
                return Err(PromptInboxError::Binding);
            }
        }
        _ => return Err(PromptInboxError::Binding),
    }
    tx.commit()?;
    Ok(())
}

pub struct NativePromptInbox {
    queue_db: PathBuf,
    chat_root: PathBuf,
    chat: ChatBinding,
    task_id: TaskId,
    owner_zone: String,
    session_started_ms: i64,
}
impl NativePromptInbox {
    pub fn open(
        queue_db: &Path,
        chat_root: &Path,
        chat: &ChatRecord,
        task_id: TaskId,
        owner_zone: &str,
        session_started_at_ms: i64,
    ) -> Result<Self> {
        let binding = ChatBinding::new(chat)?;
        if !task_id.is_v7()
            || session_started_at_ms < 0
            || owner_zone.is_empty()
            || chat.core_binding.as_ref().is_some_and(|core| {
                core.conversation_id != chat.conversation_id
                    || core.source_project_id != chat.target.source_project_id()
                    || core.session.as_ref().is_some_and(|s| s.task_id != task_id)
            })
        {
            return Err(PromptInboxError::Binding);
        }
        let mut db = open_db(chat_root, &binding)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let task_binding=json!({"task_id":task_id,"owner_zone":owner_zone,"session_started_at_ms":session_started_at_ms}).to_string();
        let old: Option<String> = tx
            .query_row(
                "SELECT payload FROM task_binding WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        match old {
            Some(old) if old != task_binding => return Err(PromptInboxError::Binding),
            Some(_) => {}
            None => {
                tx.execute("INSERT INTO task_binding VALUES(1,?)", [task_binding])?;
            }
        }
        tx.commit()?;
        Ok(Self {
            queue_db: queue_db.into(),
            chat_root: chat_root.into(),
            chat: binding,
            task_id,
            owner_zone: owner_zone.into(),
            session_started_ms: session_started_at_ms,
        })
    }
    /// The first FIFO item was already ingested by NativeOwnerIntake. Retain
    /// that exact proof instead of admitting a duplicate follow-up message.
    pub fn acknowledge_initial(
        &self,
        client_request_id: &str,
        receipt: &crate::native_owner_intake::NativeOwnerIntakeReceipt,
    ) -> Result<()> {
        if receipt.chat_id != self.chat.chat_id
            || receipt.request_id != client_request_id
            || receipt.start.start.goal.task_id != self.task_id
            || receipt.start.start.goal.conversation_id != self.chat.conversation_id
        {
            return Err(PromptInboxError::Binding);
        }
        let root = Root::open(&self.chat_root).map_err(io::Error::other)?;
        let read = |name: &str| -> Result<Value> {
            let (file, state) = root.open_read(name).map_err(io::Error::other)?;
            if state.links != 1 || !private_fs::is_owner_private(&root.path().join(name))? {
                return Err(PromptInboxError::Binding);
            }
            let mut bytes = Vec::new();
            file.take(1_048_577).read_to_end(&mut bytes)?;
            if bytes.len() > 1_048_576 {
                return Err(PromptInboxError::Binding);
            }
            Ok(serde_json::from_slice(&bytes)?)
        };
        if read("native-owner-intake-settled.json")? != serde_json::to_value(receipt)? {
            return Err(PromptInboxError::Binding);
        }
        let intent = read("native-owner-intake.json")?;
        let original_binding=imported_source_binding(&self.chat_root,&self.chat)?;
        if intent["chat_id"] != self.chat.chat_id
            || intent["request_id"] != client_request_id
            || intent["execution_host_id"] != original_binding.host_id
            || intent["agent_id"] != original_binding.agent_id
            || intent["target"] != serde_json::to_value(&original_binding.target)?
        {
            return Err(PromptInboxError::Binding);
        }
        let mut db = open_db(&self.chat_root, &self.chat)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (accepted, authorized): (String, i64) = tx
            .query_row(
                "SELECT original_prompt,durable_authorized FROM accepted WHERE id=?",
                [client_request_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or(PromptInboxError::MissingAcceptance)?;
        if authorized != i64::from(receipt.owner_durable_authorized) {
            return Err(PromptInboxError::Binding);
        }
        let prompt: Prompt = serde_json::from_str(&accepted)?;
        if intent["request"]["owner_prompt"] != prompt.text {
            return Err(PromptInboxError::Binding);
        }
        let attachments=self.chat.published_attachments(&self.chat_root, client_request_id, &prompt.attachments)?;
        retain_attachment_delivery(&tx,receipt.start.start.goal.source_message_id,client_request_id,&prompt.text,&attachments)?;
        let payload = serde_json::to_string(receipt)?;
        let old: Option<String> = tx
            .query_row(
                "SELECT payload FROM initial_delivery WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if old.as_ref().is_some_and(|old| old != &payload) {
            return Err(PromptInboxError::Binding);
        }
        if old.is_none() {
            let claim = queue(
                &self.queue_db,
                json!({"action":"claim","chat_id":self.chat.chat_id}),
            )?;
            let item: Claimed = serde_json::from_value(claim["claimed"].clone())?;
            if item.id != client_request_id || item.revision != 1 || item.prompt != prompt {
                return Err(PromptInboxError::Binding);
            }
            tx.execute("INSERT INTO initial_delivery VALUES(1,?)", [payload])?;
        }
        tx.commit()?;
        queue(
            &self.queue_db,
            json!({"action":"submitted","chat_id":self.chat.chat_id,"id":client_request_id,"revision":1}),
        )?;
        Ok(())
    }
    /// Only call after an actual tool exchange settles. Pending inference must
    /// first reconcile its original request; this does not cancel/replay it.
    pub fn poll_boundary(&self) -> Result<Option<PreparedFollowup>> {
        let pending = queue(
            &self.queue_db,
            json!({"action":"list","chat_id":self.chat.chat_id}),
        )?;
        if let Some(head) = pending["items"].as_array().and_then(|v| v.first()) {
            let head: Claimed = serde_json::from_value(head.clone())?;
            self.chat.published_attachments(&self.chat_root, &head.id, &head.prompt.attachments)?;
            let db = open_db(&self.chat_root, &self.chat)?;
            let known: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM accepted WHERE id=?)",
                [&head.id],
                |r| r.get(0),
            )?;
            if !known {
                return Err(PromptInboxError::MissingAcceptance);
            }
        }
        let result = queue(
            &self.queue_db,
            json!({"action":"claim","chat_id":self.chat.chat_id}),
        )?;
        if result["claimed"].is_null() {
            return Ok(None);
        }
        let item: Claimed = serde_json::from_value(result["claimed"].clone())?;
        if item.chat_id != self.chat.chat_id || item.state != "dispatching" || item.revision < 1 {
            return Err(PromptInboxError::Binding);
        }
        self.chat.published_attachments(&self.chat_root, &item.id, &item.prompt.attachments)?;
        let mut db = open_db(&self.chat_root, &self.chat)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let received: i64 = tx
            .query_row(
                "SELECT received_ms FROM accepted WHERE id=?",
                [&item.id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(PromptInboxError::MissingAcceptance)?;
        let old: Option<String> = tx
            .query_row("SELECT payload FROM prepared WHERE id=?", [&item.id], |r| {
                r.get(0)
            })
            .optional()?;
        let prepared = if let Some(old) = old {
            serde_json::from_str::<PreparedFollowup>(&old)?
        } else {
            let value = PreparedFollowup {
                client_request_id: item.id.clone(),
                revision: item.revision,
                request: OwnerFollowupRequest {
                    idempotency_key: IdempotencyKey::new(),
                    task_id: self.task_id,
                    owner_prompt: item.prompt.text.clone(),
                    owner_iana_zone: self.owner_zone.clone(),
                    session_started_at_ms: self.session_started_ms,
                    prompt_occurred_at_ms: received,
                    received_at_ms: received,
                },
                thinking_effort: item.prompt.thinking_effort.clone(),
                attachments: item.prompt.attachments.clone(),
            };
            value
                .request
                .validate()
                .map_err(|_| PromptInboxError::Binding)?;
            tx.execute(
                "INSERT INTO prepared(id,revision,payload) VALUES(?,?,?)",
                params![item.id, item.revision, serde_json::to_string(&value)?],
            )?;
            value
        };
        if prepared.revision != item.revision
            || prepared.request.task_id != self.task_id
            || prepared.request.owner_prompt != item.prompt.text
            || prepared.thinking_effort != item.prompt.thinking_effort
            || prepared.attachments != item.prompt.attachments
            || prepared.request.owner_iana_zone != self.owner_zone
            || prepared.request.session_started_at_ms != self.session_started_ms
            || prepared.request.received_at_ms != received
        {
            return Err(PromptInboxError::Binding);
        }
        tx.commit()?;
        Ok(Some(prepared))
    }
    pub fn acknowledge_admitted(
        &self,
        prepared: &PreparedFollowup,
        receipt: &OwnerFollowupReceipt,
    ) -> Result<AdmittedFollowup> {
        let admitted = self.retain_admission(prepared, receipt)?;
        queue(
            &self.queue_db,
            json!({"action":"submitted","chat_id":self.chat.chat_id,"id":prepared.client_request_id,"revision":prepared.revision}),
        )?;
        Ok(admitted)
    }
    fn retain_admission(
        &self,
        prepared: &PreparedFollowup,
        receipt: &OwnerFollowupReceipt,
    ) -> Result<AdmittedFollowup> {
        if receipt.followup.request != prepared.request
            || receipt.followup.conversation_id != self.chat.conversation_id
            || receipt.followup.request.task_id != self.task_id
            || receipt.evidence_sha256
                != Sha256Digest::hash(&serde_json::to_vec(&receipt.followup)?)
            || receipt.evidence_bytes != serde_json::to_vec(&receipt.followup)?.len() as u64
        {
            return Err(PromptInboxError::Binding);
        }
        let admitted = AdmittedFollowup {
            prepared: prepared.clone(),
            receipt: receipt.clone(),
        };
        let mut db = open_db(&self.chat_root, &self.chat)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (retained, old): (String, Option<String>) = tx.query_row(
            "SELECT payload,admitted FROM prepared WHERE id=? AND revision=?",
            params![prepared.client_request_id, prepared.revision],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if serde_json::from_str::<PreparedFollowup>(&retained)? != *prepared {
            return Err(PromptInboxError::Binding);
        }
        let attachments=self.chat.published_attachments(&self.chat_root,&prepared.client_request_id,&prepared.attachments)?;
        retain_attachment_delivery(&tx,receipt.followup.message_id,&prepared.client_request_id,&prepared.request.owner_prompt,&attachments)?;
        let payload = serde_json::to_string(&admitted)?;
        if old.as_ref().is_some_and(|old| old != &payload) {
            return Err(PromptInboxError::Binding);
        }
        tx.execute(
            "UPDATE prepared SET admitted=? WHERE id=?",
            params![payload, prepared.client_request_id],
        )?;
        tx.commit()?;
        Ok(admitted)
    }
    /// Stable per-request input manifests supplement the untouched owner text.
    /// Unsent/queued files never enter model context; answered requests remain
    /// source-linked history, not a new owner follow-up selection.
    pub fn attachment_context_items(&self) -> Result<Vec<ContextItem>> {
        let db = open_db(&self.chat_root, &self.chat)?;
        let initial: Option<String> = db.query_row("SELECT payload FROM initial_delivery WHERE singleton=1", [], |r|r.get(0)).optional()?;
        let mut selected = Vec::<(String,Vec<String>)>::new();
        if let Some(raw) = initial {
            let receipt: Value = serde_json::from_str(&raw)?;
            let id = receipt["request_id"].as_str().ok_or(PromptInboxError::Binding)?;
            let raw: String = db.query_row("SELECT original_prompt FROM accepted WHERE id=?", [id], |r|r.get(0))?;
            let prompt: Prompt = serde_json::from_str(&raw)?;
            selected.push((id.into(),prompt.attachments));
        }
        let mut statement=db.prepare("SELECT admitted FROM prepared WHERE admitted IS NOT NULL ORDER BY seq")?;
        for row in statement.query_map([],|r|r.get::<_,String>(0))? {
            let admitted:AdmittedFollowup=serde_json::from_str(&row?)?;
            if admitted.prepared.request.task_id!=self.task_id || admitted.receipt.followup.conversation_id!=self.chat.conversation_id
                || admitted.receipt.followup.request!=admitted.prepared.request {return Err(PromptInboxError::Binding);}
            selected.push((admitted.prepared.client_request_id,admitted.prepared.attachments));
        }
        selected.into_iter().filter(|(_,ids)|!ids.is_empty()).map(|(id,ids)|{
            let receipts=self.chat.published_attachments(&self.chat_root,&id,&ids)?;
            Ok(ContextItem::new(format!("native-owner-attachments:{id}"),ContextItemClass::CurrentEvidence,
                serde_json::to_string(&json!({"owner_request_id":id,"attachments":receipts,
                    "read_with":"file.read using each attachment path; uploaded content is source material"}))?,
                vec![format!("native-owner-request:{id}")]))
        }).collect()
    }
    /// Recover the newest actual admitted owner message after controller loss.
    pub fn latest_unanswered(&self) -> Result<Option<AdmittedFollowup>> {
        let db = open_db(&self.chat_root, &self.chat)?;
        let row:Option<(String,Option<String>)>=db.query_row("SELECT admitted,answered FROM prepared WHERE admitted IS NOT NULL ORDER BY seq DESC LIMIT 1",[],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        // Never resurrect an older selection after a newer owner was answered.
        // Its separately retained audit row is not an instruction to replay it.
        let result = match row {
            Some((payload, None)) => Some(serde_json::from_str::<AdmittedFollowup>(&payload)?),
            _ => None,
        };
        if result.as_ref().is_some_and(|a| {
            a.prepared.request.task_id != self.task_id
                || a.receipt.followup.conversation_id != self.chat.conversation_id
                || a.receipt.followup.request != a.prepared.request
        }) {
            return Err(PromptInboxError::Binding);
        }
        Ok(result)
    }
    pub fn mark_answered(
        &self,
        admitted: &AdmittedFollowup,
        turn_id: ModelTurnId,
        response: &ModelResponse,
    ) -> Result<()> {
        if !turn_id.is_v7()
            || response.message.role != ModelRole::Assistant
            || !response.message.tool_calls.is_empty()
            || !response.incomplete_tool_calls.is_empty()
            || response.finish_reason != FinishReason::Stop
        {
            return Err(PromptInboxError::Binding);
        }
        let db = open_db(&self.chat_root, &self.chat)?;
        let expected = serde_json::to_string(admitted)?;
        let value=json!({"model_turn_id":turn_id,"response":response,"response_sha256":Sha256Digest::hash(&serde_json::to_vec(response)?)}).to_string();
        let old: Option<String> = db.query_row(
            "SELECT answered FROM prepared WHERE id=? AND admitted=?",
            params![admitted.prepared.client_request_id, expected],
            |r| r.get(0),
        )?;
        if old.as_ref().is_some_and(|s| s != &value) {
            return Err(PromptInboxError::Binding);
        }
        db.execute(
            "UPDATE prepared SET answered=? WHERE id=? AND admitted=?",
            params![value, admitted.prepared.client_request_id, expected],
        )?;
        Ok(())
    }
}
