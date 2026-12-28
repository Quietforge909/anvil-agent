//! Full-platform memory execution with bound model/owner provenance.
use super::*;
use crate::persistent_memory::{Kind, Mode, Scope};
use crate::persistent_memory_tools as tools;
use serde_json::json;

impl CumulativeDirectoryToolControl<'_> {
    pub(super) fn execute_persistent_memory(
        &self,
        call: &ToolCallProposal,
        turn: Option<ModelTurnId>,
        now: i64,
    ) -> Value {
        self.persistent_memory_operation(call,turn,now).unwrap_or_else(|error|json!({"status":"failed","recoverable":true,"error_code":"persistent_memory","message":error.to_string(),"execution_state":"not_replayed"}))
    }
    fn persistent_memory_operation(
        &self,
        call: &ToolCallProposal,
        turn: Option<ModelTurnId>,
        now: i64,
    ) -> Result<Value, Box<dyn std::error::Error>> {
        let _availability = crate::persistent_memory_binding::enter(self.persistent_memory);
        let active = self.memory.active_goal_plan(self.initial_binding.task_id)?;
        let fallback_project = active.goal.project_id.map_or_else(|| "General".into(), |id| id.to_string());
        let library = crate::persistent_memory_binding::BoundLibrary::select(self.persistent_memory, &fallback_project)?;
        let store = library.store();
        let root = store.root();
        if self.execution_workspace_root.starts_with(root)
            || root.starts_with(&self.execution_workspace_root)
        {
            return Err("Memory storage must be outside the model-writable project".into());
        }
        let project = library.project.clone();
        let mut source = json!({"task":self.initial_binding.task_id,"tool_call":call.call_id});
        if let Some(turn) = turn {
            let binding = self
                .memory
                .bound_model_dispatch(turn, self.evidence)?
                .ok_or("Missing bound model dispatch")?;
            source["model_request_sha256"] = json!(binding.model_request_sha256);
            source["model_turn"] = json!(turn);
        }
        let mut scope = Scope {
            project,
            chat: active.goal.conversation_id.to_string(),
            source,
        };
        let input = &call.arguments;
        if let Some(definition) = tools::definition(&call.name) {
            let mut model_fields = input.clone();
            if let Some(o) = model_fields.as_object_mut() {
                o.remove("expected_workspace_revision");
            }
            local_ai_core::ToolSchemaValidator::compile(
                &definition.input_schema,
                local_ai_core::ToolSchemaLimits::default(),
            )?
            .validate(&model_fields)?;
        }
        let action = input["action"]
            .as_str()
            .unwrap_or(if input.get("text").is_some() {
                "write"
            } else {
                "read"
            });
        if input.as_object().is_none_or(|o| {
            o.keys().any(|k| {
                !matches!(
                    k.as_str(),
                    "action"
                        | "query"
                        | "id"
                        | "text"
                        | "mode"
                        | "token_budget"
                        | "target"
                        | "target_path"
                        | "sources"
                        | "expected_workspace_revision"
                )
            })
        }) {
            return Err("Use only the fields in this memory tool's contract".into());
        }
        let rules = matches!(
            call.name.as_str(),
            "project.instruction" | "project.instructions"
        );
        let inferred_kind = if rules && input.get("target").is_none()
            && local_ai_store::short_references::enabled("memory") {
            input["id"].as_str().map(|id|store.kind_for_id(&scope,id)).transpose()?.flatten()
                .filter(|k|matches!(k,Kind::Core|Kind::Project))
        } else {None};
        let kind = if let Some(kind)=inferred_kind {kind} else if rules {
            match input["target"].as_str().unwrap_or("project") {
                "core" => Kind::Core,
                "project" => Kind::Project,
                _ => return Err("target is core or project".into()),
            }
        } else if call.name == tools::PERSONAL {
            Kind::Personal
        } else {
            Kind::Knowledge
        };
        let budget = match input.get("token_budget") {
            None => 2048,
            Some(v) => v
                .as_u64()
                .filter(|n| (1..=16384).contains(n))
                .ok_or("token_budget must be an integer from 1 to 16384")?
                as usize,
        };
        if action == "write" {
            if call.name == "project.instructions" {
                return Err("Legacy project.instructions is read-only; use project.instruction for managed rules".into());
            }
            if turn.is_none() {
                return Err("A memory write requires a bound model turn".into());
            }
            let mode = match input["mode"].as_str().unwrap_or("add") {
                "add" => Mode::Add,
                "expand" => Mode::Expand,
                "replace" => Mode::Replace,
                "retire" => Mode::Retire,
                _ => return Err("mode is add, expand, replace or retire".into()),
            };
            let sources = input["sources"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            if kind == Kind::Knowledge && !matches!(mode, Mode::Retire) && sources.is_empty() {
                return Err("Knowledge needs supporting retained source references; an unsupported recollection is not a verified finding".into());
            }
            if kind == Kind::Knowledge && !matches!(mode, Mode::Retire) {
                let notes = self.research_note_store()?;
                let source_scope = self.research_note_scope()?;
                let mut observations = Vec::new();
                for source in &sources {
                    let observed = notes.observed_source(self.evidence, &source_scope, source)?;
                    if observed.linkage == "unresolved" {
                        return Err(format!("Source {source} was not observed in this chat. Read it with file.read or research.select before saving; source linkage is not a correctness verdict.").into());
                    }
                    observations.push(observed);
                }
                scope.source["source_observations"] = serde_json::to_value(observations)?;
            }
            let response = library.write(
                &scope,
                &call.call_id.to_string(),
                kind,
                mode,
                input["id"].as_str(),
                input["text"].as_str().unwrap_or(""),
                &sources,
                now,
            )?;
            return store.present_response(&scope,response);
        }
        if action != "read" {
            return Err("action is read or write".into());
        }
        if input.get("text").is_some() {
            return Err("read uses query, id or target_path; write uses text".into());
        }
        let mut output =
            json!({"status":"read","entries":[],"omitted_ids":[],"token_budget":budget});
        let mut repository_tokens = 0usize;
        if rules
            && (input.get("target_path").is_some()
                || (input.get("id").is_none() && input.get("query").is_none()))
        {
            let project = self.open_resume_project_catalog()?;
            let snapshot = project
                .current_snapshot()?
                .ok_or("Project snapshot missing")?;
            if let Some(expected) = input.get("expected_workspace_revision") {
                if expected != &json!(snapshot.workspace_revision) {
                    return Err("Workspace revision changed; refresh project state".into());
                }
            }
            let resolution = local_ai_project::InstructionResolver::new(&project)
                .resolve_for_path(
                    input["target_path"].as_str().unwrap_or("."),
                    snapshot.workspace_revision,
                    budget,
                )?;
            repository_tokens = resolution.estimated_tokens;
            let mut resolved = serde_json::to_value(&resolution)?;
            resolved["instructions"] = json!(
                resolution
                    .chain
                    .iter()
                    .map(|i| {
                        let mut row = serde_json::to_value(&i.record).expect("instruction");
                        row["applicability"] = json!(i.applicability);
                        row
                    })
                    .collect::<Vec<_>>()
            );
            resolved
                .as_object_mut()
                .expect("resolution")
                .remove("chain");
            // Preserve the original path resolver's top-level contract for
            // legacy callers as well as its exact precedence and integrity data.
            output
                .as_object_mut()
                .expect("output")
                .extend(resolved.as_object().expect("resolution").clone());
        }
        let entries = if let Some(id) = input["id"].as_str() {
            store.read(&scope, id)?.into_iter().collect()
        } else if rules {
            let (mut entries, status) = library.recall(
                &scope,
                input["query"].as_str().unwrap_or(""),
                Some(&Kind::Project),
            )?;
            output["retrieval"] = status;
            entries.extend(store.search(
                &scope,
                Some(&Kind::Core),
                input["query"].as_str().unwrap_or(""),
                16,
            )?);
            entries
        } else {
            let (entries, status) = library.recall(
                &scope,
                input["query"].as_str().unwrap_or(""),
                Some(&kind),
            )?;
            output["retrieval"] = status;
            entries
        };
        let mut used = repository_tokens;
        let mut selected = Vec::new();
        let mut omitted = Vec::new();
        for entry in entries {
            if if rules {
                !matches!(entry.kind, Kind::Core | Kind::Project)
            } else {
                entry.kind != kind
            } {
                continue;
            }
            let rendered = tools::public_entry(&entry,store.public_id(&entry)?);
            let cost = rendered.to_string().len().div_ceil(3);
            if used + cost > budget {
                omitted.push(store.public_id(&entry)?);
                continue;
            }
            used += cost;
            store.observe(&scope, &entry)?;
            selected.push(rendered);
        }
        output["entries"] = json!(selected);
        output["omitted_ids"] = json!(omitted);
        output["estimated_tokens"] = json!(used);
        output["repository_estimated_tokens"] = json!(repository_tokens);
        output["managed_estimated_tokens"] = json!(used.saturating_sub(repository_tokens));
        Ok(output)
    }
}
