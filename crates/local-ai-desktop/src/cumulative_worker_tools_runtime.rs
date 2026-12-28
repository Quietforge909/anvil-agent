//! Fresh resource observations for discovery and request-bound tool schemas.
use super::*;
use crate::runtime_catalog::CumulativeResourceObservation;

pub(super) const CONTEXT_ITEM_ID: &str = "platform-worker-status";

fn state_tail_enabled() -> bool {
    local_ai_core::tool_presentation::var("LOCAL_AI_CACHE_STATE_LAYOUT").as_deref() == Ok("tail")
}

fn lifecycle_event(handle: &str, state: &Value, code: Value, signal: Value, receipt: Sha256Digest) -> Result<Value, CumulativePlatformError> {
    let facts = serde_json::json!({"resource":handle,"state":state,"exit_code":code,"exit_signal":signal});
    let mut event = facts;
    event["event_id"] = serde_json::json!(canonical_json_sha256(&event)?);
    event["receipt_evidence_sha256"] = serde_json::json!(receipt);
    Ok(event)
}

impl CumulativeDirectoryToolControl<'_> {
    pub(super) fn record_browser_lifecycle(&self, surface: &mut CumulativeModelToolSurface, tool: &str, observation: &ActionObservation) -> Result<(), CumulativePlatformError> {
        if !state_tail_enabled() || observation.status != ActionStatus::Passed { return Ok(()); }
        let output = &observation.output;
        let state = match tool {
            "browser.session.start" if output.get("opened_at_ms").is_some() => "open",
            "browser.session.close" if output.get("closed_at_ms").is_some() => "closed",
            _ => return Ok(()),
        };
        if let (Some(id), Some(evidence)) = (output["browser_session_id"].as_str(), observation.evidence_sha256) {
            surface.record_worker_lifecycle(lifecycle_event(&format!("browser:{id}"), &serde_json::json!(state), Value::Null, Value::Null, evidence)?);
        }
        Ok(())
    }
    pub(super) fn acknowledge_unified_worker_output(
        &self, surface: &mut CumulativeModelToolSurface, tool: &str, output: &Value,
    ) -> Result<(), CumulativePlatformError> {
        if !local_ai_tools::process::names::is_tool(tool) { return Ok(()); }
        for receipt in output.get("results").and_then(Value::as_array).into_iter().flatten()
            .filter_map(|row|row.get("receipt")) {
            let handle=receipt.get("terminal_session_id").and_then(Value::as_str).map(|id|format!("terminal:{id}"))
                .or_else(||receipt.get("job_id").and_then(Value::as_str).map(|id|format!("job:{id}")));
            if let Some(handle)=handle {
                surface.first_worker_result_delivery(format!("{handle}:{}",worker_change_key(receipt)?));
                if receipt.get("result").is_some_and(|v|!v.is_null()) {
                    surface.remember_finished_worker_receipt(handle,put_evidence_json(self.evidence,receipt)?.sha256);
                }
            }
        }
        Ok(())
    }

    pub(super) fn observe_worker_tools<R, T, E: local_ai_browser::BrowserEngine, S: ?Sized>(
        &self,
        runtime: &CumulativeToolRuntimeSession<'_, '_, R, T, E, S>,
        surface: &mut CumulativeModelToolSurface,
        observed_at_ms: i64,
    ) -> Result<CumulativeResourceObservation, CumulativePlatformError> {
        let mut handles = self
            .current_worker_checkpoint(WorkerLane::Background)?
            .checkpoint
            .open_external_handles
            .clone();
        handles.extend(surface.known_worker_handles());
        handles.sort();
        handles.dedup();
        let finished = surface
            .finished_worker_receipts()
            .iter()
            .map(|(handle, sha)| Ok((handle.clone(), read_evidence_json(self.evidence, *sha)?)))
            .collect::<Result<BTreeMap<String, Value>, CumulativePlatformError>>()?;
        let mut observation = runtime.observe_tool_resources(&handles, &finished, observed_at_ms);
        observation.availability.inherit_short_handles(surface.resource_availability());
        surface.bind_resource_availability(observation.availability.clone());
        surface.load_resource_recovery_tools()?;
        Ok(observation)
    }

    pub(super) fn worker_tool_context(
        &self,
        surface: &mut CumulativeModelToolSurface,
        observation: &CumulativeResourceObservation,
    ) -> Result<Option<ContextItem>, CumulativePlatformError> {
        worker_context(self.evidence, surface, observation)
    }
}

fn worker_identity(handle: &str) -> Option<(&str, &str, &str, &str)> {
    if let Some(id) = handle.strip_prefix("terminal:") {
        Some((
            "terminal",
            "terminal_session_id",
            id,
            "terminal.session",
        ))
    } else if let Some(id) = handle.strip_prefix("browser:") {
        Some(("browser", "browser_session_id", id, "browser.action"))
    } else {
        handle
            .strip_prefix("job:")
            .map(|id| ("job", "job_id", id, "process.job"))
    }
}

fn worker_change_key(receipt: &Value) -> Result<String, CumulativePlatformError> {
    let basis = receipt
        .get("result")
        .filter(|v| !v.is_null())
        .or_else(|| receipt.get("projection").filter(|v| !v.is_null()))
        .unwrap_or(receipt);
    // Observation timestamps change without new output. Key delivery by facts,
    // so polling a running worker does not repeatedly inject its old output.
    Ok(
        canonical_json_sha256(&serde_json::json!({"state":receipt.get("state"),
        "output":find_value(basis,"output"), "stdout":find_value(basis,"stdout"),
        "stderr":find_value(basis,"stderr"), "exit_code":find_value(basis,"exit_code"),
        "exit_signal":find_value(basis,"exit_signal"),
        "observation_error":receipt.get("observation_error"),"live_progress":receipt.get("live_progress")}))?
        .to_string(),
    )
}

fn worker_context(
    evidence: &EvidenceStore,
    surface: &mut CumulativeModelToolSurface,
    observation: &CumulativeResourceObservation,
) -> Result<Option<ContextItem>, CumulativePlatformError> {
    worker_context_mode(evidence, surface, observation, state_tail_enabled())
}

fn worker_context_mode(
    evidence: &EvidenceStore,
    surface: &mut CumulativeModelToolSurface,
    observation: &CumulativeResourceObservation,
    stable_tail: bool,
) -> Result<Option<ContextItem>, CumulativePlatformError> {
    let mut latest_finished = BTreeMap::new();
    for (handle, receipt) in &observation.workers {
        if let Some(result) = receipt.get("result").filter(|v| !v.is_null())
            && let Some((kind, _, _, _)) = worker_identity(handle)
        {
            let finished = result
                .get("finished_at_ms")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let candidate = (finished, handle.as_str());
            if latest_finished
                .get(kind)
                .is_none_or(|prior| &candidate > prior)
            {
                latest_finished.insert(kind, candidate);
            }
        }
    }
    let mut workers = Vec::new();
    let mut remaining_preview_bytes: usize = 8_192;
    for (handle, receipt) in &observation.workers {
        let retained = put_evidence_json(evidence, receipt)?;
        // A reserved ID without a backend record is kept in recovery evidence,
        // never presented as an actual worker or an actionable target.
        if receipt["state"] == "not_registered" {
            continue;
        }
        if stable_tail {
            surface.record_worker_lifecycle(lifecycle_event(handle, &receipt["state"], find_value(receipt,"exit_code").cloned().unwrap_or(Value::Null), find_value(receipt,"exit_signal").cloned().unwrap_or(Value::Null), retained.sha256)?);
        }
        let Some((kind, field, id, observe_tool)) = worker_identity(handle) else {
            continue;
        };
        let result = receipt.get("result").filter(|v| !v.is_null());
        if result.is_some() {
            surface.remember_finished_worker_receipt(handle.clone(), retained.sha256);
        }
        let basis = result
            .or_else(|| receipt.get("projection").filter(|v| !v.is_null()))
            .unwrap_or(receipt);
        let first = surface
            .first_worker_result_delivery(format!("{handle}:{}", worker_change_key(receipt)?));
        // Keep the newest completed worker of each kind visible across turns
        // and compaction, while delivering its full output preview only once.
        if result.is_some()
            && !first
            && latest_finished
                .get(kind)
                .is_none_or(|(_, latest)| *latest != handle.as_str())
        {
            continue;
        }
        let mut view = serde_json::json!({"worker_type":kind,field:id,"observe_tool":observe_tool,"target":receipt.get("name").and_then(Value::as_str).unwrap_or(id),
            "state":receipt.get("state").cloned().unwrap_or(serde_json::json!("unknown")),
            "observed_at_ms":receipt.get("observed_at_ms"),"receipt_evidence_sha256":retained.sha256,
            "exit_code":find_value(basis,"exit_code"),"exit_signal":find_value(basis,"exit_signal"),
            "elapsed_ms":find_value(basis,"elapsed_ms"),"name":receipt.get("name"),"new_output_available":first});
        if let Some((alias,_))=observation.availability.short_handles.iter().find(|(_,full)|full.as_str()==id) {
            view[field]=serde_json::json!(alias);
            view["target"]=serde_json::json!(alias);
            view["short_handle"]=serde_json::json!(alias);
        }
        if first {
            let mut chunks = Vec::new();
            collect_output(basis, &mut chunks);
            chunks.dedup();
            let complete = chunks.join("\n");
            let limit = remaining_preview_bytes.min(4_096);
            let end = if complete.len() <= limit {
                complete.len()
            } else {
                complete
                    .char_indices()
                    .map(|(offset, _)| offset)
                    .take_while(|offset| *offset <= limit)
                    .last()
                    .unwrap_or(0)
            };
            view["output_preview"] = serde_json::json!(&complete[..end]);
            view["output_truncated"] = serde_json::json!(end < complete.len());
            remaining_preview_bytes = remaining_preview_bytes.saturating_sub(end);
        }
        if let Some(error) = receipt.get("observation_error") {
            view["observation_error"] = error.clone();
        }
        if kind == "browser" {
            if receipt["state"] == "close_required" { view["observe_tool"] = serde_json::json!("browser.session.close"); }
            view["recovery_action"] = receipt.get("recovery_action").cloned().unwrap_or(Value::Null);
            for field in ["current_url", "page_id", "snapshot_sha256", "has_element_refs", "access", "headless", "visible_mode_configured", "mode_recovery_hint"] {
                view[field] = receipt.get(field).cloned().unwrap_or(Value::Null);
            }
        }
        workers.push(view);
    }
    let mut state_view = serde_json::json!({"kind":"current_worker_status","workers":workers,
        "terminals":if workers.iter().any(|w|w["worker_type"]=="terminal"){"listed above"}else{"none"},
        "jobs":if workers.iter().any(|w|w["worker_type"]=="job"){"listed above"}else{"none"},
        "browsers":if workers.iter().any(|w|w["worker_type"]=="browser"){"listed above"}else{"none"}});
    if !observation.availability.artifacts.is_empty() {
        let references = observation
            .availability
            .artifacts
            .iter()
            .map(|(reference, object)| {
                let canonical=format!("artifact-{}",object.sha256);
                let reference=observation.availability.short_handles.iter()
                    .find(|(alias,identity)|alias.starts_with('a') && *identity==&canonical)
                    .map_or(reference,|(alias,_)|alias);
                serde_json::json!({"artifact_ref": reference, "sha256": object.sha256, "bytes": object.bytes})
            })
            .collect::<Vec<_>>();
        state_view["quarantined_artifacts"] = serde_json::json!({
            "instruction": "Match the download by SHA-256, then pass its listed artifact_ref to artifact.import with a project-relative destination.",
            "references": references,
        });
    }
    state_view["instruction"] = serde_json::json!("Short handles j1/t1/b1 identify jobs/terminals/browsers in this task and survive compaction/restart; use them where an ID or target is requested. Full IDs and worker names still work. Status was observed before this request and can change while you think. A completed process accepts no input. Observe retains its output; starting another process creates a new session. For a browser requiring observation, use browser.action command.kind=observe or close it; clicks and navigation resume after recovery.");
    if stable_tail {
        let events = surface.worker_lifecycle_events();
        state_view["observed_lifecycle_events"] = serde_json::json!(&events[events.len().saturating_sub(64)..]);
        state_view["earlier_lifecycle_events_retained"] = serde_json::json!(events.len().saturating_sub(64));
    }
    // Preserve the baseline representation exactly when the candidate is off.
    Ok(Some(ContextItem::new(
        CONTEXT_ITEM_ID,
        ContextItemClass::ActiveExecutionState,
        serde_json::to_string(&state_view)?,
        vec!["platform-worker-status:v1".into()],
    )))
}

fn find_value<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    match value {
        Value::Object(object) => object
            .get(key)
            .or_else(|| object.values().find_map(|value| find_value(value, key))),
        Value::Array(values) => values.iter().find_map(|value| find_value(value, key)),
        _ => None,
    }
}

fn collect_output(value: &Value, chunks: &mut Vec<String>) {
    match value {
        Value::Object(object) => {
            for (key, value) in object {
                if matches!(key.as_str(), "head_text" | "tail_text" | "message" | "stdout" | "stderr") {
                    if let Some(text) = value.as_str().filter(|text| !text.is_empty()) {
                        chunks.push(text.into());
                    }
                } else {
                    collect_output(value, chunks);
                }
            }
        }
        Value::Array(values) => {
            for value in values {
                collect_output(value, chunks);
            }
        }
        _ => (),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn worker_context_exposes_request_bound_artifact_import_references() {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
        let (_, mut surface, _) = fixture();
        let digest = Sha256Digest::hash(b"downloaded content");
        let reference = format!("artifact-{}", &digest.to_string()[..16]);
        let mut observation = CumulativeResourceObservation {
            availability: Default::default(),
            workers: Vec::new(),
        };
        let empty = worker_context_mode(&evidence, &mut surface, &observation, false)
            .unwrap()
            .unwrap();
        let empty: Value = serde_json::from_str(&empty.content).unwrap();
        assert!(empty.get("quarantined_artifacts").is_none());
        observation.availability.artifacts.insert(
            reference.clone(),
            local_ai_core::tool_owned_state::ArtifactState {
                sha256: digest,
                bytes: 18,
            },
        );
        for stable_tail in [false, true] {
            let view = worker_context_mode(&evidence, &mut surface, &observation, stable_tail)
                .unwrap()
                .unwrap();
            let view: Value = serde_json::from_str(&view.content).unwrap();
            let artifacts = &view["quarantined_artifacts"];
            assert_eq!(artifacts["references"], serde_json::json!([
                {"artifact_ref": reference, "sha256": digest, "bytes": 18}
            ]));
            assert!(artifacts["instruction"].as_str().unwrap().contains("artifact.import"));
            assert_eq!(view["workers"], serde_json::json!([]));
        }
    }
    #[test]
    fn worker_context_uses_frozen_short_artifact_reference_without_changing_evidence() {
        let root=tempfile::tempdir().unwrap();
        let evidence=EvidenceStore::open(root.path().join("evidence")).unwrap();
        let (_,mut surface,_)=fixture();
        let digest=Sha256Digest::hash(b"downloaded content");
        let legacy=format!("artifact-{}",&digest.to_string()[..16]);
        let canonical=format!("artifact-{digest}");
        let mut observation=CumulativeResourceObservation{availability:Default::default(),workers:vec![]};
        observation.availability.artifacts.insert(legacy.clone(),local_ai_core::tool_owned_state::ArtifactState{sha256:digest,bytes:18});
        observation.availability.allowed_targets.insert("artifact.import".into(),BTreeMap::from([("artifact_ref".into(),vec![legacy.clone(),canonical])]));
        observation.availability.inherit_short_handles(None);
        let view=worker_context_mode(&evidence,&mut surface,&observation,false).unwrap().unwrap();
        let value:Value=serde_json::from_str(&view.content).unwrap();
        assert_eq!(value["quarantined_artifacts"]["references"],serde_json::json!([{"artifact_ref":"a1","sha256":digest,"bytes":18}]));
        assert!(observation.availability.artifacts.contains_key(&legacy));
        let once=worker_context_mode(&evidence,&mut surface,&observation,false).unwrap().unwrap();
        assert_eq!(view.content,once.content);
    }

    #[test]
    fn lifecycle_tail_appends_only_confirmed_changes_and_survives_state_serialization() {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
        let (catalog, mut surface, focus) = fixture();
        let mut observation = CumulativeResourceObservation {availability:Default::default(),workers:vec![("job:worker-one".into(),serde_json::json!({"state":"running","observed_at_ms":1}))]};
        worker_context_mode(&evidence,&mut surface,&observation,true).unwrap();
        observation.workers[0].1["observed_at_ms"] = serde_json::json!(2);
        worker_context_mode(&evidence,&mut surface,&observation,true).unwrap();
        assert_eq!(surface.worker_lifecycle_events().len(),1);
        observation.workers[0].1 = receipt("completed",3,"done");
        let delivered = worker_context_mode(&evidence,&mut surface,&observation,true).unwrap().unwrap();
        let v:Value=serde_json::from_str(&delivered.content).unwrap();
        assert_eq!(v["observed_lifecycle_events"].as_array().unwrap().len(),2);
        assert_eq!(v["observed_lifecycle_events"][0]["state"],"running");
        assert_eq!(v["observed_lifecycle_events"][1]["exit_code"],0);
        let saved:crate::cumulative_tool_surface::CumulativeModelToolSurfaceState=serde_json::from_str(&serde_json::to_string(&surface.state()).unwrap()).unwrap();
        assert_eq!(saved.worker_lifecycle_events.len(),2);
        surface = CumulativeModelToolSurface::restore(&catalog, saved.scope.clone(), &focus, &saved).unwrap();
        worker_context_mode(&evidence,&mut surface,&observation,true).unwrap();
        assert_eq!(surface.worker_lifecycle_events().len(),2);
        observation.workers = vec![("job:reserved".into(), serde_json::json!({"state":"not_registered","observation_error":"missing backend"}))];
        worker_context_mode(&evidence,&mut surface,&observation,true).unwrap();
        assert_eq!(surface.worker_lifecycle_events().len(),2);
    }
    use local_ai_core::{OwnerId, PlanId};
    use local_ai_memory::PlanToolFocus;

    fn fixture() -> (
        crate::runtime_catalog::CumulativeToolCatalog,
        CumulativeModelToolSurface,
        PlanToolFocus,
    ) {
        let catalog = crate::runtime_catalog::full_catalog_stress_fixture();
        let focus = PlanToolFocus {
            preferred_tools: vec!["file.read".into()],
            allow_additional_tool_requests: true,
            reason: "worker state regression".into(),
        };
        let scope = crate::cumulative_tool_surface::CumulativeToolSurfaceScope {
            owner_id: OwnerId::new(),
            task_id: TaskId::new(),
            plan_id: PlanId::new(),
            plan_revision: 1,
            plan_integrity_sha256: Sha256Digest::hash(b"workers"),
            node_id: PlanNodeId::new(),
        };
        let surface = CumulativeModelToolSurface::open(&catalog, scope, &focus).unwrap();
        (catalog, surface, focus)
    }
    fn receipt(state: &str, at: i64, text: &str) -> Value {
        serde_json::json!({"state":state,"observed_at_ms":at,"result":{"finished_at_ms":at,"outcome":{"value":{"exit_code":0,"stdout":{"head_text":text,"tail_text":""}}}}})
    }
    #[test]
    fn typed_completed_status_survives_restart_without_repeating_output_or_exposing_reserved_ids() {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
        let (catalog, mut surface, focus) = fixture();
        let observation = CumulativeResourceObservation {
            availability: Default::default(),
            workers: vec![
                ("job:job-older".into(), receipt("finished", 1, "old job")),
                ("job:job-current".into(), receipt("finished", 2, "new job")),
                (
                    "terminal:term-current".into(),
                    receipt("completed", 3, "terminal output"),
                ),
                (
                    "terminal:reserved".into(),
                    serde_json::json!({"state":"not_registered","observation_error":"unknown session"}),
                ),
            ],
        };
        let first = worker_context(&evidence, &mut surface, &observation)
            .unwrap()
            .unwrap();
        let first: Value = serde_json::from_str(&first.content).unwrap();
        assert_eq!(first["workers"].as_array().unwrap().len(), 3);
        let state = surface.state();
        let scope = state.scope.clone();
        surface = CumulativeModelToolSurface::restore(&catalog, scope, &focus, &state).unwrap();
        let next = worker_context(&evidence, &mut surface, &observation)
            .unwrap()
            .unwrap();
        let next: Value = serde_json::from_str(&next.content).unwrap();
        let rows = next["workers"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        for row in rows {
            assert!(row.get("handle").is_none());
            assert!(row.get("output_preview").is_none());
        }
        let job = rows.iter().find(|row| row["worker_type"] == "job").unwrap();
        assert_eq!(job["job_id"], "job-current");
        assert_eq!(job["observe_tool"], "process.job");
        assert!(job.get("terminal_session_id").is_none());
        assert_eq!(job["state"], "finished");
        let term = rows
            .iter()
            .find(|row| row["worker_type"] == "terminal")
            .unwrap();
        assert_eq!(term["terminal_session_id"], "term-current");
        assert_eq!(term["observe_tool"], "terminal.session");
        assert!(term.get("job_id").is_none());
    }
    #[test]
    fn running_output_delivery_tracks_content_changes_not_observation_timestamps() {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
        let (_, mut surface, _) = fixture();
        let mut observation = CumulativeResourceObservation {
            availability: Default::default(),
            workers: vec![(
                "terminal:running".into(),
                serde_json::json!({"state":"running","observed_at_ms":1,"projection":{"observed_at_ms":1,"output":{"head_text":"first"}}}),
            )],
        };
        let first = worker_context(&evidence, &mut surface, &observation)
            .unwrap()
            .unwrap();
        assert!(first.content.contains("output_preview"));
        observation.workers[0].1["observed_at_ms"] = serde_json::json!(2);
        observation.workers[0].1["projection"]["observed_at_ms"] = serde_json::json!(2);
        let same = worker_context(&evidence, &mut surface, &observation)
            .unwrap()
            .unwrap();
        assert!(!same.content.contains("output_preview"));
        observation.workers[0].1["projection"]["output"]["head_text"] =
            serde_json::json!("first\nsecond");
        let changed = worker_context(&evidence, &mut surface, &observation)
            .unwrap()
            .unwrap();
        assert!(changed.content.contains("second"));
        assert!(changed.content.contains("output_preview"));
    }
}
