//! Notebook wiring on the complete platform. Scope comes from the active binding.
use super::*;
use crate::cumulative_research_notes::{self as notes, Scope, Store};
fn open_notebook(path: &std::path::Path, binding: PersistentMemoryBinding<'_>) -> Result<Store, notes::NoteError> {
    match binding {
        PersistentMemoryBinding::LegacyEnvironment => Store::open(path),
        PersistentMemoryBinding::Disabled => Store::open_with_references(path, None),
        PersistentMemoryBinding::Selected {store,..} => Store::open_with_references(path,
            local_ai_store::short_references::enabled("research-notes").then_some(store.root())),
    }
}
impl CumulativeDirectoryToolControl<'_> {
    pub(super) fn research_note_scope(&self) -> Result<Scope, CumulativePlatformError> {
        let active = self.memory.active_goal_plan(self.initial_binding.task_id)?;
        Ok(Scope {
            owner: self.owner_id.to_string(),
            project: self.initial_binding.source_project_id.map_or_else(
                || format!("workbench:{}", self.initial_binding.workbench_id),
                |id| id.to_string(),
            ),
            conversation: active.goal.conversation_id.to_string(),
        })
    }
    pub(super) fn research_note_store(&self) -> Result<Store, CumulativePlatformError> {
        Ok(open_notebook(&self.layout.agent_workflows.join("research-notes.db"), self.persistent_memory)?)
    }
    pub(super) fn execute_research_note_call(
        &self,
        call: &ToolCallProposal,
        at: i64,
    ) -> Result<Value, CumulativePlatformError> {
        let request = match notes::parse_request(&call.arguments) {
            Ok(request) => request,
            Err(feedback) => return Ok(feedback),
        };
        let run = || -> Result<Value, CumulativePlatformError> {
            let helper = crate::cumulative_research_helper::configured_path()
                .and_then(|p| crate::cumulative_research_helper::Inbox::open(&p).ok());
            let scope = self.research_note_scope()?;
            if let notes::Request::Get { id, revision } = &request
                && id.starts_with("h-") {
                return Ok(match helper {
                    Some(h) if revision.is_none_or(|r|r==1) => h.get(&scope,id).unwrap_or_else(|e|serde_json::json!({"status":"failed","recoverable":true,"message":e.to_string()})),
                    _ => serde_json::json!({"status":"failed","recoverable":true,"message":"Helper record unavailable in this scope/revision"}),
                });
            }
            let helper_query = if let notes::Request::Query {query,offset,limit,assessments}=&request {
                if assessments.is_empty() || assessments.contains(&notes::Assessment::Unverified) {
                    helper.as_ref().and_then(|h|h.query(&scope,query,*offset,*limit).ok())
                } else {None}
            } else {None};
            let mut result=self.research_note_store()?.execute(
                self.evidence,
                &scope,
                call.call_id,
                request,
                at,
            )?;
            if let Some(h)=helper_query {result["helper_findings"]=h;}
            Ok(result)
        };
        Ok(match run() {
            Ok(v) => v,
            Err(e) => serde_json::json!({"status":"failed","recoverable":true,
            "error_code":"research_note_operation_failed","message":e.to_string(),
            "instruction":"Inspect the operation fields; query/get the selected record before revising. Existing claims remain retained."}),
        })
    }
    pub(super) fn observe_research_note_source(&self, tool: &str, observation: &ActionObservation) {
        if (!notes::enabled() && !crate::persistent_memory_tools::enabled())
            || !self.profile.owner_monitored
            || observation.status != ActionStatus::Passed
            || !matches!(tool, "file.read" | "research" | "research.select")
        {
            return;
        }
        let result = (|| -> Result<(), CumulativePlatformError> {
            if let Some(path)=crate::cumulative_research_helper::configured_path() {
                let result=(|| -> Result<(),crate::cumulative_research_helper::Error> {
                    let inbox=crate::cumulative_research_helper::Inbox::open(&path)?;
                    inbox.observe(&self.research_note_scope().map_err(|_|crate::cumulative_research_helper::Error::Invalid("scope"))?,tool,&observation.output)
                })();
                if let Err(e)=result {eprintln!("background_research_observation_warning: {e}");}
            }
            self.research_note_store()?.observe(
                self.evidence,
                &self.research_note_scope()?,
                tool,
                &observation.output,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis()
                    .min(i64::MAX as u128) as i64,
            )?;
            Ok(())
        })();
        // Advisory source indexing must not overturn a successful underlying action.
        if let Err(e) = result {
            eprintln!("research_note_source_index_warning: {e}");
        }
    }
    pub(super) fn research_notes_context(
        &self,
    ) -> Result<Option<ContextItem>, CumulativePlatformError> {
        if !notes::enabled() || !self.profile.owner_monitored {
            return Ok(None);
        }
        let mut summary = self
            .research_note_store()?
            .summary(self.evidence, &self.research_note_scope()?)?;
        if let Some(path)=crate::cumulative_research_helper::configured_path() {
            let result=(|| -> Result<Value,crate::cumulative_research_helper::Error> {
                let scope=self.research_note_scope().map_err(|_|crate::cumulative_research_helper::Error::Invalid("scope"))?;
                let active=self.memory.active_goal_plan(self.initial_binding.task_id).map_err(|_|crate::cumulative_research_helper::Error::Invalid("goal"))?;
                let inbox=crate::cumulative_research_helper::Inbox::open(&path)?;
                inbox.activate(&scope,&active.goal.immutable_objective)?;
                inbox.summary(&scope)
            })();
            match result {
                Ok(value)=>summary["background_helper"]=value,
                Err(e)=>eprintln!("background_research_context_warning: {e}"),
            }
        }
        let text = format!(
            "RESEARCH NOTEBOOK — current project/chat; model-assessed research data\n{summary}"
        );
        let sha = Sha256Digest::hash(text.as_bytes());
        Ok(Some(
            ContextItem::new(
                notes::CONTEXT_ITEM,
                ContextItemClass::ActiveExecutionState,
                text,
                vec![format!("research-notes:state:{sha}")],
            )
            .with_priority(1000),
        ))
    }
}

#[cfg(test)]
mod native_notebook_binding_tests {
    use super::*;
    use std::sync::Arc;
    fn no_rank(_: &str,_: &str,_:&[crate::semantic_finder::Document])->Result<crate::semantic_finder::Ranking,String> {
        Err("Notebook opening must not invoke semantic ranking".into())
    }
    fn claim()->notes::Request {
        notes::Request::Save {id:None,expected_revision:None,claim:"Notebook uses the selected owner library.".into(),
            assessment:notes::Assessment::Unverified,applicability:"Selected project and chat".into(),
            rationale:"Scoped native fixture".into(),topics:vec!["native".into()],support:vec![],counter:vec![],open_questions:vec![]}
    }
    #[test]
    fn notebook_aliases_use_selected_library_and_disabled_memory_never_falls_back() {
        let settings=Arc::new(local_ai_core::tool_presentation::ToolPresentationSettings::from_behavior_manifest(
            br#"{"id":"native-notebook-binding","environment":{}}"#,
            local_ai_core::tool_presentation::SchemaMode::Current).unwrap());
        let _scope=settings.enter();
        assert!(local_ai_store::short_references::enabled("research-notes"));
        let temp=tempfile::tempdir().unwrap();
        let owner=temp.path().join("selected-library");std::fs::create_dir(&owner).unwrap();
        let owner=owner.canonicalize().unwrap();
        let library=crate::persistent_memory::Store::open_with_short_references(&owner,true).unwrap();
        let selected=PersistentMemoryBinding::Selected {store:&library,project:"demo",rank:&no_rank};
        let path=temp.path().join("core-notebook.db");
        let evidence=EvidenceStore::open(temp.path().join("evidence")).unwrap();
        let scope=notes::Scope {owner:"owner".into(),project:"demo".into(),conversation:"selected-chat".into()};
        let call=local_ai_core::MessageId::new();
        let first={let mut store=open_notebook(&path,selected).unwrap();store.execute(&evidence,&scope,call,claim(),1).unwrap()};
        assert_eq!(first["claim"]["id"],"n1");
        assert!(owner.join("short-references.sqlite").is_file());
        let mut reopened=open_notebook(&path,selected).unwrap();
        assert_eq!(reopened.execute(&evidence,&scope,call,claim(),2).unwrap(),first);
        let other=notes::Scope {conversation:"other-chat".into(),..scope.clone()};
        assert!(reopened.execute(&evidence,&other,local_ai_core::MessageId::new(),notes::Request::Get{id:"n1".into(),revision:None},3).is_err());
        let mut disabled=open_notebook(&temp.path().join("disabled-notebook.db"),PersistentMemoryBinding::Disabled).unwrap();
        let saved=disabled.execute(&evidence,&scope,local_ai_core::MessageId::new(),claim(),4).unwrap();
        assert!(saved["claim"]["id"].as_str().unwrap().starts_with("n-"));
        assert_ne!(saved["claim"]["id"],"n1");
    }
}
