//! Existing accepted process attempts only; presentation never starts or adopts a job.
use super::*;
use local_ai_tools::process::native_windows::{WindowsProcessProfile, observe_live_process};
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    version: u16,
    scope: ActivityScope,
    call: MessageId,
    turn: Option<ModelTurnId>,
    ordinal: u64,
    attempt: ActionAttemptId,
    action: ActionId,
    profile: WindowsProcessProfile,
    workspace: Option<PathBuf>,
    overlay: Option<Sha256Digest>,
}
/// Trusted native executor hook. Observation failure cannot veto execution.
pub(crate) fn notify_process_binding(
    attempt: ActionAttemptId,
    action: ActionId,
    profile: WindowsProcessProfile,
    execution_workspace_root: Option<PathBuf>,
    draft_overlay_sha256: Option<Sha256Digest>,
) {
    let Some(store) = current() else {
        return;
    };
    let frame = CURRENT_CALL.with(|slot| slot.borrow().clone());
    let result = (|| -> Result<()> {
        let (scope, call, turn) = frame.ok_or("Process observation has no active model call")?;
        if scope != store.scope || profile.chat_id != scope.conversation_id {
            return Err("Process observation scope differs".into());
        }
        let db = store.connect()?;
        let raw: String = db.query_row(
            "SELECT record FROM activity WHERE key=?",
            [format!("call:{call}")],
            |r| r.get(0),
        )?;
        let record: Record = serde_json::from_str(&raw)?;
        if record.scope != scope || record.call_id != Some(call) || record.model_turn_id != turn {
            return Err("Process call source changed".into());
        }
        let binding = Binding {
            version: 1,
            scope,
            call,
            turn,
            ordinal: record.ordinal,
            attempt,
            action,
            profile,
            workspace: execution_workspace_root,
            overlay: draft_overlay_sha256,
        };
        let bytes = serde_json::to_string(&binding)?;
        let previous: Option<String> = db
            .query_row(
                "SELECT record FROM process_observations WHERE attempt=?",
                [attempt.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        if previous.as_ref().is_some_and(|p| p != &bytes) {
            return Err("Process attempt observation binding changed".into());
        }
        db.execute(
            "INSERT OR IGNORE INTO process_observations VALUES(?,?,?)",
            params![attempt.to_string(), i64::try_from(binding.ordinal)?, bytes],
        )?;
        Ok(())
    })();
    if let Err(error) = result {
        store.note_error(format!("Process observation unavailable: {error}"));
    }
}
impl NativeActivityStore {
    pub(crate) fn live_process_work(&self) -> Result<Vec<Value>> {
        let db = self.connect()?;
        let present: Option<i64> = db
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='process_observations'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if present.is_none() {
            return Ok(Vec::new());
        }
        let mut query =
            db.prepare("SELECT record FROM process_observations ORDER BY ordinal DESC LIMIT 8")?;
        let rows = query
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut work = Vec::new();
        let mut pins = self
            .process_request_pins
            .lock()
            .map_err(|_| "Process observation continuity unavailable")?;
        for raw in rows {
            let b: Binding = serde_json::from_str(&raw)?;
            if b.version != 1
                || b.scope != self.scope
                || b.profile.chat_id != self.scope.conversation_id
            {
                continue;
            }
            let record = self.record(b.ordinal)?;
            if record.scope != b.scope
                || record.call_id != Some(b.call)
                || record.model_turn_id != b.turn
            {
                return Err("Process activity call changed".into());
            }
            if let Some(proof) = record.sources.observation.as_ref() {
                if proof.action_id != b.action || proof.attempt_id != b.attempt {
                    return Err("Process activity attempt changed".into());
                }
            }
            let Some(observed) = observe_live_process(
                &b.profile,
                b.attempt,
                pins.get(&b.attempt).copied(),
                b.workspace.as_deref(),
                b.overlay,
            )?
            else {
                continue;
            };
            if pins.len() >= 64 && !pins.contains_key(&b.attempt) {
                pins.pop_first();
            }
            pins.insert(b.attempt, observed.request_sha256);
            if observed.finished {
                continue;
            }
            if observed.output.get("error").is_some()
                || observed.output["operation_started"] == false
            {
                return Err("Process progress has no verified stream capture".into());
            }
            let mut text = String::new();
            let mut total = 0u64;
            let mut retained = 0u64;
            let mut truncated = false;
            let mut streams = Vec::new();
            for name in ["stdout", "stderr"] {
                let stream = &observed.output[name];
                let head = stream["head_text"].as_str().unwrap_or("");
                let produced = stream["total_bytes"]
                    .as_u64()
                    .ok_or("Process stream byte count missing")?;
                let kept = stream["retained_bytes"]
                    .as_u64()
                    .ok_or("Process retained byte count missing")?;
                total = total.saturating_add(produced);
                retained = retained.saturating_add(kept);
                if !text.is_empty() {
                    text.push_str("\n\n");
                }
                text.push_str(&format!(
                    "{name} · HEAD: first {kept} retained bytes / {produced} observed bytes\n"
                ));
                text.push_str(&redacted_text(head));
                truncated |= stream["truncated"] == true;
                streams.push(json!({"name":name,"total_bytes":stream["total_bytes"],"retained_bytes":stream["retained_bytes"],"truncated":stream["truncated"],"retained_evidence_sha256":stream["retained_evidence_sha256"]}));
            }
            work.push(json!({"id":format!("process:{}",b.attempt),"tool":record.tool,"model_tool":record.model_tool,"ordinal":b.ordinal,"text":text,"state":format!("Observed process progress · {retained}/{total} bytes retained · HEAD8192 per stream{}",if truncated{" · truncated, no continuing tail"}else{""}),"truncated":truncated,"provisional":false,"capture":"head","request_sha256":observed.request_sha256,"configuration_sha256":observed.configuration_sha256,"observation_sha256":observed.observation_sha256,"streams":streams}));
        }
        Ok(work)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn trusted_process_binding_uses_actual_nested_call_frame_and_never_launches() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("chat");
        local_ai_host::private_fs::create_directory(&root).unwrap();
        let evidence = EvidenceStore::open(temp.path().join("evidence")).unwrap();
        let scope = ActivityScope {
            host_id: "component".into(),
            agent_id: "D1".into(),
            conversation_id: ConversationId::new(),
            session_id: SessionId::new(),
            task_id: TaskId::new(),
            workbench_id: WorkbenchId::new(),
        };
        let store = Arc::new(NativeActivityStore::open(&root, scope.clone(), &evidence).unwrap());
        let _scope = store.enter();
        let executable = local_ai_tools::process::PinnedExecutable {
            name: "metadata-only".into(),
            path: root.join("not-executed.exe"),
            sha256: Sha256Digest::hash(b"component metadata only"),
        };
        let profile = WindowsProcessProfile {
            version: 1,
            chat_id: scope.conversation_id,
            mode: local_ai_tools::process::WindowsAccessMode::Full,
            workspace_root: None,
            state_root: root.join("not-created"),
            evidence_root: evidence.root().into(),
            worker: executable.clone(),
            supervisor: executable,
            shells: vec![],
            project_access: None,
            maximum_timeout_ms: 60000,
        };
        notify_process_binding(
            ActionAttemptId::new(),
            ActionId::new(),
            profile.clone(),
            None,
            None,
        );
        assert_eq!(
            store
                .connect()
                .unwrap()
                .query_row("SELECT COUNT(*) FROM process_observations", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
        let outer = ToolCallProposal {
            call_id: MessageId::new(),
            name: "process".into(),
            arguments: json!({"operation":"run"}),
        };
        let _outer = store.track_call(&outer, None);
        let outer_attempt = ActionAttemptId::new();
        {
            let inner = ToolCallProposal {
                call_id: MessageId::new(),
                name: "process".into(),
                arguments: json!({"operation":"run"}),
            };
            let _inner = store.track_call(&inner, None);
            notify_process_binding(
                ActionAttemptId::new(),
                ActionId::new(),
                profile.clone(),
                None,
                None,
            );
        }
        notify_process_binding(outer_attempt, ActionId::new(), profile.clone(), None, None);
        let db = store.connect().unwrap();
        let raw: String = db
            .query_row(
                "SELECT record FROM process_observations WHERE attempt=?",
                [outer_attempt.to_string()],
                |r| r.get(0),
            )
            .unwrap();
        let binding: Binding = serde_json::from_str(&raw).unwrap();
        assert_eq!(binding.call, outer.call_id);
        assert_eq!(binding.scope, scope);
        let mut foreign = profile.clone();
        foreign.chat_id = ConversationId::new();
        notify_process_binding(ActionAttemptId::new(), ActionId::new(), foreign, None, None);
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM process_observations", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            2
        );
        assert!(!profile.state_root.exists());
    }
    #[test]
    #[ignore = "Explicit pinned current CPU worker/supervisor and retained fixture directory"]
    fn actual_owned_process_projects_ui_head_before_exit_and_preserves_capture_limit() {
        use local_ai_tools::process::native_windows::WindowsProcessManager;
        use local_ai_tools::process::{
            PinnedExecutable, WindowsAccessMode, WindowsProcessRequest, WindowsShell,
        };
        use std::time::{Duration, Instant};
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("chat");
        let workspace = temp.path().join("work");
        for path in [&root, &workspace] {
            local_ai_host::private_fs::create_directory(path).unwrap();
        }
        let evidence = EvidenceStore::open(root.join("evidence")).unwrap();
        let scope = ActivityScope {
            host_id: "actual-cpu-component".into(),
            agent_id: "D1".into(),
            conversation_id: ConversationId::new(),
            session_id: SessionId::new(),
            task_id: TaskId::new(),
            workbench_id: WorkbenchId::new(),
        };
        let store = Arc::new(NativeActivityStore::open(&root, scope.clone(), &evidence).unwrap());
        let _scope = store.enter();
        let pin = |name: &str, variable: &str| {
            let path = PathBuf::from(
                std::env::var_os(variable).expect("Explicit current pinned executable"),
            );
            PinnedExecutable {
                name: name.into(),
                sha256: Sha256Digest::hash(&std::fs::read(&path).unwrap()),
                path,
            }
        };
        let profile = WindowsProcessProfile {
            version: 1,
            chat_id: scope.conversation_id,
            mode: WindowsAccessMode::Full,
            workspace_root: Some(workspace),
            state_root: root.join("process"),
            evidence_root: evidence.root().into(),
            worker: pin("actual-native-worker", "LOCAL_AI_NATIVE_WINDOWS_WORKER"),
            supervisor: pin(
                "actual-native-supervisor",
                "LOCAL_AI_NATIVE_PROCESS_SUPERVISOR",
            ),
            shells: vec![],
            project_access: None,
            maximum_timeout_ms: 60000,
        };
        let manager = WindowsProcessManager::new(profile.clone()).unwrap();
        let mut samples = Vec::new();
        for (command, needle, truncated) in [
            (
                "[Console]::Write('live-first'); Start-Sleep -Seconds 3; [Console]::Write('live-last')",
                "live-first",
                false,
            ),
            (
                "[Console]::Write(('X' * 10000)); Start-Sleep -Seconds 3",
                "XXXXX",
                true,
            ),
        ] {
            let call = ToolCallProposal {
                call_id: MessageId::new(),
                name: "process".into(),
                arguments: json!({"operation":"run"}),
            };
            let _call = store.track_call(&call, None);
            let attempt = ActionAttemptId::new();
            notify_process_binding(
                attempt,
                ActionId::new(),
                manager.profile().clone(),
                None,
                None,
            );
            manager
                .start(
                    attempt,
                    observed_now_ms(),
                    WindowsProcessRequest {
                        shell: WindowsShell::Powershell,
                        command: command.into(),
                        working_directory: ".".into(),
                        timeout_ms: 60000,
                    },
                )
                .unwrap();
            let begin = Instant::now();
            let mut saw = false;
            loop {
                let work = store.live_process_work().unwrap();
                if let Some(item) = work
                    .iter()
                    .find(|item| item["id"] == format!("process:{attempt}"))
                {
                    if item["text"].as_str().unwrap_or("").contains(needle) {
                        assert!(!item["text"].as_str().unwrap().contains("live-last"));
                        assert!(item["state"].as_str().unwrap().contains("HEAD8192"));
                        assert_eq!(item["truncated"], truncated);
                        if truncated {
                            assert_eq!(item["streams"][0]["total_bytes"], 10000);
                            assert_eq!(item["streams"][0]["retained_bytes"], 8192);
                            assert!(
                                item["state"]
                                    .as_str()
                                    .unwrap()
                                    .contains("no continuing tail")
                            );
                        }
                        samples.push(item.clone());
                        saw = true;
                        break;
                    }
                }
                assert!(
                    begin.elapsed() < Duration::from_secs(25),
                    "No live UI-shaped output before fixture deadline"
                );
                std::thread::sleep(Duration::from_millis(40));
            }
            assert!(saw);
            let end = Instant::now();
            loop {
                let observed = manager.observe(attempt).unwrap();
                if let Some(output) = observed.output {
                    assert_eq!(output["exit_code"], 0);
                    break;
                }
                assert!(end.elapsed() < Duration::from_secs(25));
                std::thread::sleep(Duration::from_millis(40));
            }
            assert!(
                !store
                    .live_process_work()
                    .unwrap()
                    .iter()
                    .any(|item| item["id"] == format!("process:{attempt}"))
            );
        }
        let target = PathBuf::from(
            std::env::var_os("LOCAL_AI_NATIVE_LIVE_UI_EVIDENCE_DIR")
                .expect("Explicit private evidence output"),
        );
        assert!(target.is_dir());
        std::fs::write(target.join("ui-work-before-exit.json"),serde_json::to_vec_pretty(&json!({"scope":"Actual isolated CPU process -> native activity binding -> UI-shaped live work. Not model/UI qualification","profile":profile,"samples":samples,"model_invoked":false})).unwrap()).unwrap();
        fn retain(source: &Path, target: &Path) {
            local_ai_host::private_fs::create_directory(target).unwrap();
            for entry in std::fs::read_dir(source).unwrap() {
                let entry = entry.unwrap();
                if entry.file_type().unwrap().is_dir() {
                    retain(&entry.path(), &target.join(entry.file_name()));
                } else if entry.file_type().unwrap().is_file() {
                    std::fs::copy(entry.path(), target.join(entry.file_name())).unwrap();
                }
            }
        }
        retain(temp.path(), &target.join("owned-fixture"));
    }
}
#[cfg(test)]
#[path = "process_non_gating_tests.rs"]
mod non_gating_tests;
