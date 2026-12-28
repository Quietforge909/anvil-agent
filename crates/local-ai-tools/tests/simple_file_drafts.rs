use local_ai_controller::{ActionProposal, ActionReconciler, ActionStatus, ToolExecutor};
use local_ai_core::{
    ActionId, CapabilityGrant, CapabilityName, CorrelationId, DraftId, FinishReason, GrantBudget,
    IdempotencyKey, IncompleteToolCall, MessageId, ResourceId, ResourceScope, RetrySafety,
    SessionId, Sha256Digest, TaskId, ToolSchemaLimits,
};
use local_ai_store::{DraftStore, EvidenceStore};
use local_ai_tools::{
    DraftLimits, DraftManager, DraftManagerError, DraftToolExecutor, DraftToolIdentity,
    FILE_WRITE_TOOL, NativeProjectFilesystem, QualificationState, ToolCatalog, ToolHealth,
    ToolHealthState, ToolName, ToolVersion, WorkspaceRevisionProvider, draft_tool_registrations,
    prepare_output_limited_file_write,
};
use serde_json::{Value, json};
use std::{cell::Cell, fs};
use tempfile::TempDir;

struct Revision(Cell<Sha256Digest>);
impl WorkspaceRevisionProvider for Revision {
    fn current_workspace_revision(&self) -> Result<Sha256Digest, DraftManagerError> {
        Ok(self.0.get())
    }
}
struct Fixture {
    root: TempDir,
    state: TempDir,
    task: TaskId,
    revision: Revision,
    filesystem: NativeProjectFilesystem,
    evidence: EvidenceStore,
    catalog: ToolCatalog,
}
impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let filesystem = NativeProjectFilesystem::open(root.path(), 8 * 1024 * 1024, 512).unwrap();
        let evidence = EvidenceStore::open(state.path().join("evidence")).unwrap();
        let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
        let identity = DraftToolIdentity {
            version: ToolVersion::parse("1.0.0").unwrap(),
            adapter_revision: "unified-writer-test".into(),
            adapter_sha256: Sha256Digest::hash(b"writer"),
            qualification: QualificationState::Qualified,
            qualification_evidence_sha256: Some(Sha256Digest::hash(b"test")),
            health: ToolHealth {
                state: ToolHealthState::Available,
                checked_at_ms: 100,
                detail: "test".into(),
            },
        };
        for registration in draft_tool_registrations(&identity).unwrap() {
            catalog.register(registration).unwrap();
        }
        Self {
            root,
            state,
            task: TaskId::new(),
            revision: Revision(Cell::new(Sha256Digest::hash(b"workspace"))),
            filesystem,
            evidence,
            catalog,
        }
    }
    fn call(&self, input: Value) -> Value {
        self.call_action(ActionId::new(), input, false)
    }
    fn call_action(&self, action_id: ActionId, input: Value, reconcile: bool) -> Value {
        let grant = CapabilityGrant {
            name: CapabilityName::parse("file.write").unwrap(),
            scope: ResourceScope::Exact(ResourceId::parse("workspace:test").unwrap()),
            budget: GrantBudget {
                max_calls: Some(100),
                max_bytes: Some(8 * 1024 * 1024),
                expires_at_ms: Some(10000),
            },
        };
        let attempt = self
            .catalog
            .pin_attempt(
                self.catalog.revision(),
                &ToolName::parse(FILE_WRITE_TOOL).unwrap(),
                action_id,
                &input,
                vec![grant.clone()],
                Sha256Digest::hash(b"profile"),
                Sha256Digest::hash(b"isolation"),
            )
            .unwrap();
        let proposal = ActionProposal {
            action_id,
            session_id: SessionId::from_uuid(action_id.as_uuid()),
            correlation_id: CorrelationId::from_uuid(action_id.as_uuid()),
            idempotency_key: IdempotencyKey::from_uuid(action_id.as_uuid()),
            retry_safety: RetrySafety::RequiresReconciliation,
            action_kind: FILE_WRITE_TOOL.into(),
            required_grant: grant,
            input,
        };
        let mut store = DraftStore::open(self.state.path().join("drafts.db"), 100).unwrap();
        let mut manager = DraftManager::new(
            self.task,
            &mut store,
            &self.evidence,
            &self.filesystem,
            &self.revision,
            DraftLimits::default(),
        )
        .unwrap();
        let mut executor =
            DraftToolExecutor::new(&mut manager, &self.evidence, &self.catalog, attempt, 200);
        let observation = if reconcile {
            executor.reconcile(&proposal)
        } else {
            executor.execute(&proposal)
        }
        .unwrap();
        json!({"status":if observation.status==ActionStatus::Passed {"passed"}else{"failed"},"result":observation.output})
    }
}
fn new_file(path: &str, text: &str, complete: bool) -> Value {
    json!({"operation":"new","files":[{"path":path,"text":text,"complete":complete}]})
}
fn first(value: &Value) -> &Value {
    &value["result"]["writes"][0]
}
fn fragment(text: &str) -> IncompleteToolCall {
    IncompleteToolCall {
        call_id: MessageId::new(),
        name: FILE_WRITE_TOOL.into(),
        arguments: text.into(),
        arguments_sha256: Sha256Digest::hash(text.as_bytes()),
        arguments_bytes: u64::try_from(text.len()).unwrap(),
    }
}


#[test] #[ignore="requires LOCAL_AI_SIMPLE_FILE_DRAFTS=1 in an isolated test process"]
fn simple_stage_continue_finish_replace_and_replay(){
 assert_eq!(std::env::var("LOCAL_AI_SIMPLE_FILE_DRAFTS").unwrap(),"1");let f=Fixture::new();
 let a=f.call(json!({"operation":"stage","path":"note.txt","text":"one\n"}));let id=first(&a)["write_id"].clone();
 assert!(!f.root.path().join("note.txt").exists());
 let action=ActionId::new();let args=json!({"operation":"stage","write_id":id,"offset":4,"text":"界\n"});
 let a=f.call_action(action,args.clone(),false);assert_eq!(first(&a)["next_offset"],8);
 f.call_action(action,args.clone(),false);
 let a=f.call(json!({"operation":"finish","write_id":id}));assert_eq!(a["status"],"passed");
 assert_eq!(fs::read_to_string(f.root.path().join("note.txt")).unwrap(),"one\n界\n");
 f.call_action(action,args,false);assert_eq!(fs::read_to_string(f.root.path().join("note.txt")).unwrap(),"one\n界\n");
 let a=f.call(json!({"operation":"stage","path":"note.txt","text":"replacement\n"}));let id=first(&a)["write_id"].clone();
 f.revision.0.set(Sha256Digest::hash(b"unrelated workspace update"));
 let a=f.call(json!({"operation":"finish","write_id":id}));assert_eq!(a["status"],"passed");
 assert_eq!(fs::read_to_string(f.root.path().join("note.txt")).unwrap(),"replacement\n");
}
#[test] #[ignore="requires isolated draft-profile process"]
fn simple_conflict_keeps_both_versions_and_discard_never_changes_target(){
 let f=Fixture::new();fs::write(f.root.path().join("a.txt"),"original").unwrap();
 let a=f.call(json!({"operation":"stage","path":"a.txt","text":"draft"}));let id=first(&a)["write_id"].clone();
 fs::write(f.root.path().join("a.txt"),"owner edit").unwrap();
 let a=f.call(json!({"operation":"finish","write_id":id}));assert_eq!(a["status"],"failed");
 assert_eq!(fs::read_to_string(f.root.path().join("a.txt")).unwrap(),"owner edit");
 let a=f.call(json!({"operation":"discard","write_id":id}));assert_eq!(a["status"],"passed");
 assert_eq!(fs::read_to_string(f.root.path().join("a.txt")).unwrap(),"owner edit");
}
#[test] #[ignore="requires isolated draft-profile process"]
fn simple_interrupted_output_stays_staged_and_is_readable_only_in_its_task(){
 let f=Fixture::new();let call=prepare_output_limited_file_write(FinishReason::OutputLimit,&[fragment(r#"{"operation":"complete","path":"cut.txt","text":"partial"#)]).unwrap();
 assert_eq!(call.arguments["operation"],"stage");let a=f.call(call.arguments);let id:DraftId=serde_json::from_value(first(&a)["write_id"].clone()).unwrap();
 assert!(!f.root.path().join("cut.txt").exists());
 let mut store=DraftStore::open(f.state.path().join("drafts.db"),100).unwrap();
 {let manager=DraftManager::new(f.task,&mut store,&f.evidence,&f.filesystem,&f.revision,DraftLimits::default()).unwrap();assert_eq!(manager.read_text_for_tool(id).unwrap().1,"partial");}
 let other=DraftManager::new(TaskId::new(),&mut store,&f.evidence,&f.filesystem,&f.revision,DraftLimits::default()).unwrap();assert!(other.read_text_for_tool(id).is_err());
}
