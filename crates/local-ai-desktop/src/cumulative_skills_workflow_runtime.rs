//! Owner-selected staged skills on the complete runtime. No progress enforcement.
use super::*;
use crate::cumulative_skills::workflow::WorkflowBinding;
use crate::cumulative_skills::{self, SkillCatalog, SkillPackage};

impl CumulativeDirectoryToolControl<'_> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn load_skill_workflow(
        &self,
        catalog: &SkillCatalog,
        package: &SkillPackage,
        stage: Option<usize>,
        step: Option<usize>,
        overview: bool,
        call: &ToolCallProposal,
        model_turn_id: Option<ModelTurnId>,
        at: i64,
    ) -> Result<Value, CumulativePlatformError> {
        let template = package
            .workflow
            .as_ref()
            .ok_or(cumulative_skills::SkillError::Integrity)?;
        let store = self.skill_store()?;
        let scope = self.skill_scope();
        let old = store.load(self.evidence, scope)?;
        let package_sha = package.digest()?;
        let old_binding = old
            .as_ref()
            .and_then(|(s, _)| s.active.iter().find(|a| a.package_sha256 == package_sha))
            .and_then(|a| a.workflow.clone());
        let mut selected = old_binding.clone().unwrap_or(WorkflowBinding {
            checklist_ids: vec![],
            loaded_steps: vec![],
            navigation: vec![],
            stage: 1,
            step: Some(1),
            overview: true,
            updated_at_ms: at,
            updated_turn: None,
        });
        template.retain_loaded_steps(&mut selected)?;
        template.select(&mut selected, stage, step, overview, at)?;
        template.retain_loaded_steps(&mut selected)?;
        selected.updated_turn = self.skill_work_turn(model_turn_id)?;
        selected.track_navigation(at);
        // Activation retains package bytes before any progress binding is written.
        let (_, _, changed) =
            store.activate_with_status(self.evidence, scope, catalog, package, call.call_id, at)?;
        let checklist_scope =
            self.tactical_plan_scope(self.initial_binding.task_id, self.initial_binding.node_id)?;
        let checklists = self.checklist_store()?;
        checklists.ensure(self.evidence, &checklist_scope, at)?;
        if old_binding.is_none() {
            let labels = template.labels(&package.name);
            let request = crate::cumulative_checklist::ChecklistRequest::Add {
                items: labels.clone(),
            };
            // Allocation identity belongs to this task + exact package, not a retrying
            // load call. A crash between stores reuses the original checklist receipt.
            let seed =
                Sha256Digest::hash(&serde_json::to_vec(&(scope, package.digest()?))?).to_string();
            let allocation: MessageId = serde_json::from_value(serde_json::json!(format!(
                "{}-{}-7{}-a{}-{}",
                &seed[..8],
                &seed[8..12],
                &seed[13..16],
                &seed[17..20],
                &seed[20..32]
            )))?;
            let origin = crate::cumulative_checklist::ChecklistOrigin {
                call_id: allocation,
                model_turn_id: None,
                arguments_sha256: digest_json(&serde_json::to_value(&request)?)?,
            };
            let receipt =
                checklists.update(self.evidence, &checklist_scope, &request, origin, at)?;
            let ids = receipt
                .record
                .state
                .items
                .iter()
                .rev()
                .take(labels.len())
                .map(|i| i.id)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>();
            selected.checklist_ids = template.bind(&ids, at)?.checklist_ids;
        }
        store.bind_workflow(
            self.evidence,
            scope,
            &package.name,
            selected.clone(),
            call.call_id,
            at,
        )?;
        let current = checklists
            .load(self.evidence, &checklist_scope)?
            .ok_or(cumulative_skills::SkillError::Integrity)?;
        Ok(
            serde_json::json!({"status":"settled","name":package.name,"version":package.version,"package_sha256":package_sha,"already_active":!changed,"progress":template.view(&selected,&current.record.state,false)?,"instructions_delivery":"Requested section appears in ACTIVE SKILL next turn and after compaction. Execute its project work with normal tools now. Do not load or check status again to start execution. When its work is done, load the next_section shown in progress; the platform finishes the previous selection automatically. Checklist evidence edits are optional."}),
        )
    }

    pub(super) fn skill_work_turn(
        &self,
        _turn: Option<ModelTurnId>,
    ) -> Result<Option<i64>, CumulativePlatformError> {
        Ok(None)
    }

    pub(super) fn workflow_skills_summary(&self) -> Result<Value, CumulativePlatformError> {
        let state = self
            .skill_store()?
            .load(self.evidence, self.skill_scope())?;
        let checklist_scope =
            self.tactical_plan_scope(self.initial_binding.task_id, self.initial_binding.node_id)?;
        let checklist = self
            .checklist_store()?
            .load(self.evidence, &checklist_scope)?;
        let mut rows = Vec::new();
        if let Some((state, _)) = state {
            for active in state.active {
                let mut row = serde_json::json!({"name":active.package.name,"version":active.package.version});
                if let (Some(template), Some(binding), Some(checklist)) =
                    (&active.package.workflow, &active.workflow, &checklist)
                {
                    row["progress"] = template.view(binding, &checklist.record.state, false)?;
                } else {
                    row["status"] = serde_json::json!(if active.package.workflow.is_some() {
                        "activation_pending_checklist_binding"
                    } else {
                        "active_legacy"
                    });
                }
                rows.push(row);
            }
        }
        Ok(serde_json::json!({"active":rows}))
    }

    pub(super) fn workflow_skills_context(
        &self,
    ) -> Result<Option<ContextItem>, CumulativePlatformError> {
        let mut content = serde_json::json!({"active_skills":self.workflow_skills_summary()?,"available":self.skill_catalog().map(|c|c.search("",6)).unwrap_or_else(|_|serde_json::json!({"catalog_unavailable":true})),"instruction":"Current skill progress is platform-owned state, separate from narrative compaction. Execute the loaded section with normal tools; skill.load/status do not execute the work. Current selection, counts and next_section are already shown below; no status call is needed to rediscover them. Use catalog.load for a known execution tool. Move to a later step/stage with skill.load when ready: the platform marks the previous selected step/stage finished automatically. No skill.finish call is needed for navigation. Reopening an earlier section is review; it does not undo a finished section or finish the section you leave backward. Finished means navigation progress, not verified results. Checklist outcomes remain separate; status is not project verification."});
        if crate::cumulative_tool_surface::permanent::enabled() {
            content["instruction"] = serde_json::json!(content["instruction"].as_str().unwrap().replace("Use catalog.load for a known execution tool.", "Call familiar tools directly. For another tool's full usage guide use catalog.explore; it replaces no tools."));
        } else if crate::cumulative_tool_surface::auto_execute_load_enabled() {
            content["instruction"] = serde_json::json!(content["instruction"].as_str().unwrap().replace("Use catalog.load for a known execution tool.", "Call known execution tools directly; automatic loading handles definitions and LRU replacement."));
        }
        let extend = crate::skill_runtime_binding::extend_instructions();
        let mut retained_instructions = Vec::new();
        let mut sections = Vec::new();
        let mut sources = Vec::new();
        if let Some((state, sha)) = self
            .skill_store()?
            .load(self.evidence, self.skill_scope())?
        {
            sources.push(format!("skills:state:{sha}"));
            let scope = self
                .tactical_plan_scope(self.initial_binding.task_id, self.initial_binding.node_id)?;
            let checklist = self.checklist_store()?.load(self.evidence, &scope)?;
            for active in state.active {
                sources.push(format!("skills:package:{}", active.package_sha256));
                if let (Some(template), Some(binding), Some(checklist)) =
                    (&active.package.workflow, &active.workflow, &checklist)
                {
                    let mut section = template.view(binding, &checklist.record.state, !extend)?;
                    if extend {
                        retained_instructions.extend(template.retained_instructions(binding,
                            &active.package.name, &active.package.version, active.package_sha256)?);
                    }
                    section["name"] = serde_json::json!(active.package.name);
                    section["version"] = serde_json::json!(active.package.version);
                    sections.push(section);
                } else if active.package.workflow.is_none() {
                    // Retain compatibility for accepted imported flat packages.
                    sections.push(serde_json::json!({"name":active.package.name,"version":active.package.version,"legacy_instructions":cumulative_skills::instructions(self.evidence,&active)?,"inventory":cumulative_skills::resource_inventory(&active)}));
                }
            }
        }
        let instruction=content["instruction"].as_str().unwrap_or_default();
        content["instruction"]=serde_json::json!(format!("{instruction} Use skill.load only to select a needed next stage/step; that selection is retained for the next turn and after compaction."));
        content["loaded_sections"] = serde_json::json!(sections);
        if extend {
            content["retained_instructions"] = serde_json::json!(retained_instructions);
            content["instruction_delivery"] = serde_json::json!(
                "Previously loaded instructions remain available with later steps, across turns and compaction. The current selection and progress are separate. Older instructions do not mean their work is verified or complete.");
        }
        Ok(Some(
            ContextItem::new(
                cumulative_skills::CONTEXT_ITEM,
                ContextItemClass::ActiveExecutionState,
                serde_json::to_string(&content)?,
                sources,
            )
            .with_priority(1000),
        ))
    }
}
