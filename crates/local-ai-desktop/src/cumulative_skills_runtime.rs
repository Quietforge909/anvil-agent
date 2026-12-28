//! Advisory skill execution on the complete owner-monitored runtime.
use super::*;
use crate::cumulative_skills::{self, SkillCatalog, SkillRequest, SkillScope, SkillStore};
use cumulative_skills::builder::{self, DraftStore};

impl CumulativeDirectoryToolControl<'_> {
    pub(super) fn refresh_skill_schema(&self) -> Result<(), CumulativePlatformError> {
        let state = if cumulative_skills::enabled() {
            self.skill_store()?.load(self.evidence, self.skill_scope())?
        } else { None };
        cumulative_skills::select_schema(state.as_ref().map(|(state, _)| state));
        Ok(())
    }
    pub(super) fn skill_scope(&self) -> SkillScope {
        SkillScope {
            task_id: self.initial_binding.task_id,
            workbench_id: self.initial_binding.workbench_id,
        }
    }
    pub(super) fn skill_store(&self) -> Result<SkillStore, CumulativePlatformError> {
        Ok(SkillStore::open(
            &self.layout.agent_workflows.join("skills"),
        )?)
    }
    pub(super) fn skill_catalog(&self) -> Result<SkillCatalog, CumulativePlatformError> {
        let path = crate::skill_runtime_binding::library().ok_or_else(|| {
            crate::cumulative_skills::SkillError::Invalid("No skill library selected".into())
        })?;
        let mut catalog = SkillCatalog::open(Path::new(&path))?;
        if let Some(root) = crate::skill_runtime_binding::drafts() {
            catalog.extend_from(&DraftStore::new(Path::new(&root)).test_catalog())?;
        }
        if let Some(root) = crate::skill_runtime_binding::published() {
            catalog.extend_from(Path::new(&root))?;
        }
        Ok(catalog)
    }
    pub(super) fn execute_skill_call(
        &mut self,
        call: &ToolCallProposal,
        model_turn_id: Option<ModelTurnId>,
        at: i64,
    ) -> Result<Value, CumulativePlatformError> {
        let arguments = local_ai_core::tool_interface::canonical_skill_call(call)
            .map(|normalized| normalized.map_or_else(|| call.arguments.clone(), |c| c.arguments));
        let (request, revision_references): (SkillRequest, _) = match arguments.and_then(|mut args| {
            let references = builder::revision_references::RevisionReferences::for_arguments(&args)
                .map_err(|error| error.to_string())?;
            if let Some(references) = &references {
                references.normalize(&mut args).map_err(|error| error.to_string())?;
            }
            serde_json::from_value(args).map(|request| (request, references)).map_err(|e| e.to_string())
        }) {
            Ok(r) => r,
            Err(e) => {
                return Ok(serde_json::json!({"status":"failed","recoverable":true,
                "error_code":"invalid_skill_request","message":e.to_string()}));
            }
        };
        let result = (|| -> Result<Value, CumulativePlatformError> {
            let store = self.skill_store()?;
            let scope = self.skill_scope();
            match request {
                request @ (SkillRequest::Create { .. } | SkillRequest::ReadDraft { .. } | SkillRequest::Update { .. }
                    | SkillRequest::TestDraft { .. } | SkillRequest::Upload { .. }) => {
                    let root = crate::skill_runtime_binding::drafts().ok_or_else(|| {
                        cumulative_skills::SkillError::Invalid("Skill Builder is available in Desktop chats.".into())
                    })?;
                    let drafts = DraftStore::new(Path::new(&root));
                    let mut receipt = match request {
                        SkillRequest::Create { name, purpose, template } => {
                            drafts.create(&self.skill_catalog()?, name, purpose, template.as_deref())?
                        }
                        SkillRequest::ReadDraft { name, start_line, end_line } => drafts.read_lines(&name, start_line, end_line)?,
                        SkillRequest::Update { name, revision, start_line, end_line, replacement } => {
                            drafts.update(&name, revision, start_line, end_line, &replacement)?
                        }
                        SkillRequest::TestDraft { name, revision } => drafts.test(&name, revision)?,
                        SkillRequest::Upload { name, revision } => drafts.request_review(&name, revision)?,
                        _ => unreachable!("draft request checked above"),
                    };
                    if let Some(references) = &revision_references {
                        references.present(&mut receipt)?;
                    }
                    receipt["status"] = serde_json::json!("settled");
                    Ok(receipt)
                }
                SkillRequest::Invoke { .. } => {
                    Ok(serde_json::json!({"status":"denied","message":"Desktop Use is not included in this public build."}))
                }
                SkillRequest::Save { template } => {
                    if !cumulative_skills::workflow::enabled() {return Err(cumulative_skills::SkillError::Invalid("Staged skills are not selected for this comparison arm".into()).into());}
                    let package = if let Some(root) = crate::skill_runtime_binding::drafts() {
                        DraftStore::new(Path::new(&root)).save_local(&template)?
                    } else {
                        self.skill_catalog()?.save_draft(&template)?
                    };
                    Ok(serde_json::json!({"status":"settled","name":package.name,"version":package.version,"activated":false,"instruction":"Saved immutable workflow template. Load by name/version when useful."}))
                }
                SkillRequest::Search { query, limit } => {
                    let catalog=self.skill_catalog()?;
                    let result=crate::cumulative_catalog_discovery::skill_search(&catalog, &query, limit);
                    // A library update during vector retrieval cannot silently relabel the selection.
                    let current=self.skill_catalog()?;
                    if current.sha256!=catalog.sha256 {
                        let mut fallback=current.search(&query,limit);
                        fallback["semantic_router"]=serde_json::json!({"mode":"existing_search_fallback","status":"catalog_changed"});
                        return Ok(fallback);
                    }
                    Ok(result)
                }
                SkillRequest::Load { name, version, stage, step, overview } => {
                    let catalog = self.skill_catalog()?;
                    let state = store.load(self.evidence, scope)?;
                    let retained = state.as_ref().and_then(|(state, _)| {
                        state.active.iter().find(|active| active.package.name == name
                            && version.as_ref().is_none_or(|v| active.package.version == *v))
                    });
                    let package = match retained {
                        Some(active) => &active.package,
                        None => catalog.find(&name, version.as_deref())?,
                    };
                    if cumulative_skills::workflow::enabled() && package.workflow.is_some() {
                        return self.load_skill_workflow(&catalog,package,stage,step,overview,call,model_turn_id,at);
                    }
                    if stage.is_some()||step.is_some()||overview {return Err(cumulative_skills::SkillError::Invalid("This legacy skill has no staged template; load without stage/step/overview".into()).into());}
                    let (state, sha, changed) = store.activate_with_status(
                        self.evidence,
                        scope,
                        &catalog,
                        package,
                        call.call_id,
                        at,
                    )?;
                    let result = serde_json::json!({"status":"settled","state_sha256":sha,
                        "active":cumulative_skills::active_summary(Some(&state)),
                        "already_active":!changed,
                        "selection_changed_by_this_call":changed,
                        "instructions_delivery":"Full instructions appear in the next ACTIVE SKILLS context and remain supplied across turns and compaction. Use them directly; reloading an already active version is unnecessary. This receipt does not duplicate the body.",
                        "checklist_suggestions":package.checklist,
                        "recommended_tool_queries":package.tool_routes,
                        "tool_discovery":if crate::cumulative_tool_surface::auto_execute_load_enabled() {"Call known available execution tools directly; the platform loads definitions and validates and executes the same call. Skill loading changes neither permissions nor task progress."} else if crate::cumulative_tool_surface::direct_load_enabled() {"Use these operation descriptions to choose from the available tools. Known tool names use catalog.load. Skill loading changes neither permissions nor task progress."} else {"These are advisory catalog.search queries. Request current schemas when useful; the suggestions do not load tools or change permissions."},
                        "tracking":"Use existing checklist and plan tools to adapt and record task outcomes. Loading a skill does not complete any outcome."});
                    Ok(result)
                }
                SkillRequest::Finish {name,stage,step,ids,status,note} => {
                    if !cumulative_skills::workflow::enabled() {return Err(cumulative_skills::SkillError::Invalid("Staged skills are not selected".into()).into());}
                    let state=store.load(self.evidence,scope)?.ok_or(cumulative_skills::SkillError::Integrity)?.0;
                    let active=state.active.iter().find(|a|a.package.name==name).ok_or(cumulative_skills::SkillError::Invalid("Load the named skill first".into()))?;
                    let template=active.package.workflow.as_ref().ok_or(cumulative_skills::SkillError::Invalid("Legacy skill has no bound checklist".into()))?;
                    let mut binding=active.workflow.clone().ok_or(cumulative_skills::SkillError::Integrity)?;
                    let ids=template.target_ids(&binding,stage,step,&ids)?;
                    let request=crate::cumulative_checklist::ChecklistRequest::Update{ids,status:status.into(),note,final_answer:None};
                    let checklist_scope=self.tactical_plan_scope(self.initial_binding.task_id,self.initial_binding.node_id)?;
                    let origin=crate::cumulative_checklist::ChecklistOrigin{call_id:call.call_id,model_turn_id:None,arguments_sha256:digest_json(&call.arguments)?};
                    let receipt=self.checklist_store()?.update(self.evidence,&checklist_scope,&request,origin,at)?;
                    let receipt=self.checklist_store()?.load(self.evidence,&checklist_scope)?.unwrap_or(receipt);
                    // Checklist evidence never selects or hides workflow instructions.
                    binding.updated_at_ms=at;
                    binding.updated_turn=self.skill_work_turn(model_turn_id)?;
                    store.bind_workflow(self.evidence,scope,&name,binding.clone(),call.call_id,at)?;
                    Ok(serde_json::json!({"status":"settled","name":name,"progress":template.view(&binding,&receipt.record.state,false)?,"completion_basis":"model declaration; task checklist item 1 unchanged","next":"Checklist evidence updated; the selected section and its instructions are unchanged. Execute that section with normal tools. Only load selects another stage/step."}))
                }
                SkillRequest::ReadResource {
                    name,
                    version,
                    path,
                    byte_start,
                } => {
                    let state = store
                        .load(self.evidence, scope)?
                        .ok_or_else(|| {
                            cumulative_skills::SkillError::Invalid(
                                "Load the skill before reading its resources".into(),
                            )
                        })?
                        .0;
                    let active = state
                        .active
                        .iter()
                        .find(|a| a.package.name == name)
                        .ok_or_else(|| {
                            cumulative_skills::SkillError::Invalid(
                                "The requested skill is not active".into(),
                            )
                        })?;
                    if let Some(requested) = version
                        && requested != active.package.version
                    {
                        return Err(cumulative_skills::SkillError::Invalid(format!(
                            "Skill {name} is active at version {}. Load version {requested} before reading its resources.",
                            active.package.version,
                        )).into());
                    }
                    if path != "SKILL.md"
                        && !active.package.resources.iter().any(|resource| resource.path == path)
                    {
                        return Ok(cumulative_skills::missing_resource(active, &path));
                    }
                    Ok(cumulative_skills::resource(
                        self.evidence,
                        active,
                        &path,
                        byte_start,
                    )?)
                }
                SkillRequest::Status => {
                    if cumulative_skills::workflow::enabled() {return Ok(serde_json::json!({"status":"settled","skills":self.workflow_skills_summary()?}));}
                    let state = store.load(self.evidence, scope)?;
                    Ok(
                        serde_json::json!({"status":"settled","skills":cumulative_skills::active_summary(state.as_ref().map(|(s,_)|s))}),
                    )
                }
                SkillRequest::Unload { name } => {
                    Ok(store.unload(self.evidence, scope, &name, call.call_id, at)?)
                }
            }
        })();
        self.refresh_skill_schema()?;
        match result {
            Ok(v) => Ok(v),
            Err(e) => Ok(serde_json::json!({"status":"failed","recoverable":true,
                "error_code":"skill_operation_failed","message":e.to_string(),
                "instruction":"Use the error message to correct the requested skill/version or section. Keep using the current loaded instructions when still applicable. No script was executed."})),
        }
    }
    pub(super) fn skills_summary(&self) -> Result<Option<Value>, CumulativePlatformError> {
        if !cumulative_skills::enabled() {
            return Ok(None);
        }
        if cumulative_skills::workflow::enabled() {return Ok(Some(self.workflow_skills_summary()?));}
        let state = self
            .skill_store()?
            .load(self.evidence, self.skill_scope())?;
        Ok(Some(cumulative_skills::active_summary(
            state.as_ref().map(|(s, _)| s),
        )))
    }
    #[doc(hidden)]
    pub fn skills_context(&self) -> Result<Option<ContextItem>, CumulativePlatformError> {
        if !cumulative_skills::enabled() {
            return Ok(None);
        }
        if cumulative_skills::workflow::enabled() {return self.workflow_skills_context();}
        let catalog = self.skill_catalog();
        let selected = self
            .skill_store()?
            .load(self.evidence, self.skill_scope())?;
        let mut text = String::from(
            "REUSABLE SKILLS\nUse skill search/load when a reusable procedure fits this task. Owner instructions and current tool contracts take precedence.\n",
        );
        let mut sources = Vec::new();
        match catalog {
            Ok(catalog) => {
                text.push_str(&catalog.search("", 6).to_string());
                sources.push(format!("skills:catalog:{}", catalog.sha256));
            }
            Err(_) => text.push_str("The external skill catalog is currently unavailable. Already selected versions below remain retained in task evidence; skill status/unload still work. Report catalog failures if more skills are needed."),
        }
        if let Some((state, sha)) = selected {
            sources.push(format!("skills:state:{sha}"));
            text.push_str("\nACTIVE SKILLS — current task versions, restored independently of narrative compaction. Use these instructions directly; another load is unnecessary unless selecting a different skill/version:\n");
            for active in state.active {
                sources.push(format!("skills:package:{}", active.package_sha256));
                text.push_str(&format!(
                    "\n<skill name={:?} version={:?} sha256=\"{}\">\n",
                    active.package.name, active.package.version, active.package_sha256
                ));
                text.push_str(&cumulative_skills::instructions(self.evidence, &active)?);
                text.push_str("\n</skill>\n");
                let mut inventory = cumulative_skills::resource_inventory(&active);
                inventory["suggested_outcomes"] = serde_json::json!(active.package.checklist);
                inventory["recommended_tool_queries"] = serde_json::json!(active.package.tool_routes);
                text.push_str(&inventory.to_string());
            }
        }
        Ok(Some(
            ContextItem::new(
                cumulative_skills::CONTEXT_ITEM,
                ContextItemClass::ActiveExecutionState,
                text,
                sources,
            )
            .with_priority(1000),
        ))
    }
}
