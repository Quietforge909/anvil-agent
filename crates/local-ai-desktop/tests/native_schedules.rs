//! Native schedule component effects, calendar parity and crash reconciliation.
//! No model, installed state or real scheduled owner job is started here.
use jiff::Timestamp;
use local_ai_desktop::schedules::{
    Observation, ScheduleRunner, ScheduleStore, execute, preview_schedule,
};
use local_ai_host::private_fs;
use serde_json::{Value, json};
use std::{
    io::Write,
    path::{Path, PathBuf},
    process::Command,
};

fn at(value: &str) -> Timestamp {
    value.parse().unwrap()
}
fn request() -> Value {
    json!({"id":"00000000-0000-4000-8000-000000000001","name":"Task","prompt":"Do work","project":"General","trigger":"daily","timezone":"America/Phoenix","missed":"skip","enabled":true,"time":"10:00"})
}
fn now() -> Timestamp {
    at("2026-12-01T00:00:00Z")
}
fn store(parent: &Path) -> ScheduleStore {
    ScheduleStore::open(&parent.join("schedules")).unwrap()
}
#[derive(Default)]
struct Runner {
    busy: bool,
    launches: Vec<Value>,
    recovered: Vec<String>,
    observation: Option<Observation>,
    launch_error: Option<String>,
    observe_error: Option<String>,
    recovery_error: Option<String>,
}
impl ScheduleRunner for Runner {
    fn busy(&mut self) -> bool {
        self.busy
    }
    fn observe(&mut self, _: &str) -> Result<Option<Observation>, String> {
        if let Some(error) = &self.observe_error {
            Err(error.clone())
        } else {
            Ok(self.observation.clone())
        }
    }
    fn launch(&mut self, payload: &Value) -> Result<(), String> {
        self.launches.push(payload.clone());
        self.launch_error.clone().map_or(Ok(()), Err)
    }
    fn recover(&mut self, id: &str) -> Result<(), String> {
        self.recovered.push(id.into());
        self.recovery_error.clone().map_or(Ok(()), Err)
    }
}
fn observation(phase: &str, active: bool, can_resume: bool) -> Observation {
    Observation {
        phase: phase.into(),
        active,
        can_resume,
        active_tool: Some(json!("file.read")),
        error: None,
    }
}
fn private_file(path: &Path, bytes: &[u8]) {
    let mut f = private_fs::create_file(path, false).unwrap();
    f.write_all(bytes).unwrap();
    f.sync_all().unwrap();
}

#[test]
fn matches_all_retained_python_calendar_cases() {
    let fixture: Value =
        serde_json::from_slice(include_bytes!("fixtures/schedules-calendar-v1.json")).unwrap();
    assert_eq!(fixture["cases"].as_array().unwrap().len(), 269);
    for case in fixture["cases"].as_array().unwrap() {
        let result = preview_schedule(&case["request"], at(case["now"].as_str().unwrap()), &[]);
        if case.get("error").is_some() {
            assert!(result.is_err(), "{}: {result:?}", case["label"]);
        } else {
            assert_eq!(result.unwrap(), case["expected"], "{}", case["label"]);
        }
    }
}

fn normalize(value: &mut Value, aliases: &[(String, String)]) {
    match value {
        Value::String(s) => {
            if let Some((_, replacement)) = aliases.iter().find(|(id, _)| s == id) {
                *s = replacement.clone();
            }
        }
        Value::Array(rows) => {
            for row in rows {
                normalize(row, aliases);
            }
        }
        Value::Object(rows) => {
            for row in rows.values_mut() {
                normalize(row, aliases);
            }
        }
        _ => (),
    }
}

#[test]
fn lifecycle_matches_retained_python_after_each_operation() {
    let fixture: Value =
        serde_json::from_slice(include_bytes!("fixtures/schedules-calendar-v1.json")).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let s = store(tmp.path());
    let mut r = Runner {
        busy: true,
        ..Runner::default()
    };
    let mut clock = now();
    for case in fixture["lifecycle"].as_array().unwrap() {
        let step = &case["step"];
        match step["op"].as_str().unwrap() {
            "save" => s.save(&step["request"], clock, &[]).unwrap(),
            "action" => s
                .action(
                    request()["id"].as_str().unwrap(),
                    step["action"].as_str().unwrap(),
                    clock,
                )
                .unwrap(),
            "tick" => s.tick(clock, &mut r).unwrap(),
            "busy" => r.busy = step["value"].as_bool().unwrap(),
            "clock" => clock = at(step["value"].as_str().unwrap()),
            "observation" => {
                let v = &step["value"];
                r.observation = Some(Observation {
                    phase: v["phase"].as_str().unwrap().into(),
                    active: v["active"].as_bool().unwrap(),
                    can_resume: v["can_resume"].as_bool().unwrap(),
                    active_tool: v.get("active_tool").cloned(),
                    error: None,
                });
            }
            other => panic!("Unknown retained fixture operation {other}"),
        }
        let snapshot = s.snapshot().unwrap();
        let aliases: Vec<_> = snapshot
            .runs
            .iter()
            .enumerate()
            .map(|(i, run)| {
                (
                    run["id"].as_str().unwrap().to_owned(),
                    format!("R{}", i + 1),
                )
            })
            .collect();

        for (key, value) in [
            ("state", serde_json::to_value(snapshot).unwrap()),
            ("launches", json!(r.launches)),
            ("recovered", json!(r.recovered)),
        ] {
            let mut value = value;
            normalize(&mut value, &aliases);
            assert_eq!(value, case[key], "{key}, step {step}");
        }
    }
}

#[test]
fn owner_api_preserves_order_pause_delete_and_payload_privacy() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("schedules");
    let mut first = request();
    first["id"] = json!("ffffffff-ffff-4fff-8fff-ffffffffffff");
    for raw in [&first, &request()] {
        execute(
            &root,
            &serde_json::to_vec(&json!({"action":"save","schedule":raw})).unwrap(),
            now(),
            &[],
        )
        .unwrap();
    }
    let api = execute(&root, br#"{"action":"list"}"#, now(), &[]).unwrap();
    assert_eq!(api["schedules"][0]["id"], first["id"]);
    let s = ScheduleStore::open(&root).unwrap();
    s.action(first["id"].as_str().unwrap(), "run", now())
        .unwrap();
    assert!(
        s.action(first["id"].as_str().unwrap(), "run", now())
            .is_err()
    );
    let public = serde_json::to_string(&s.list().unwrap()).unwrap();
    assert!(!public.contains("payload"));
    // The editable schedule retains its prompt; run summaries omit only the
    // dispatch payload, matching the retained desktop API.
    assert!(public.contains("Do work"));
    s.action(first["id"].as_str().unwrap(), "pause", now())
        .unwrap();
    let snap = s.snapshot().unwrap();
    assert_eq!(snap.runs[0]["status"], "skipped");
    assert_eq!(snap.runs[0]["reason"], "Paused by owner.");
    s.action(first["id"].as_str().unwrap(), "enable", now())
        .unwrap();
    s.action(first["id"].as_str().unwrap(), "run", now())
        .unwrap();
    s.action(first["id"].as_str().unwrap(), "delete", now())
        .unwrap();
    assert_eq!(s.list().unwrap().len(), 1);
    assert_eq!(
        s.snapshot().unwrap().runs[1]["reason"],
        "Schedule removed by owner."
    );
    assert!(
        execute(
            &root,
            br#"{"action":"list","project_root":"escape"}"#,
            now(),
            &[]
        )
        .is_err()
    );
    let bytes = std::fs::read(root.join("schedules.json")).unwrap();
    let mut unchanged = request();
    s.save(&unchanged, at("2026-12-02T00:00:00Z"), &[]).unwrap();
    assert_eq!(std::fs::read(root.join("schedules.json")).unwrap(), bytes);
    unchanged["project"] = json!("Linked project");
    assert!(s.save(&unchanged, now(), &[]).is_err());
    s.save(&unchanged, now(), &["Linked project".into()])
        .unwrap();
}

#[test]
fn due_runs_catch_up_skip_and_do_not_overlap() {
    let tmp = tempfile::tempdir().unwrap();
    let s = store(tmp.path());
    s.save(&request(), now(), &[]).unwrap();
    let mut r = Runner {
        busy: true,
        ..Runner::default()
    };
    s.tick(at("2026-12-01T17:01:00.500Z"), &mut r).unwrap();
    let snap = s.snapshot().unwrap();
    assert_eq!(snap.runs[0]["status"], "skipped");
    assert_eq!(snap.runs[0]["reason"], "The scheduler missed the trigger.");
    assert!(r.launches.is_empty());
    let mut raw = request();
    raw["missed"] = json!("catch-up");
    s.save(&raw, now(), &[]).unwrap();
    s.tick(at("2026-12-04T17:10:00Z"), &mut r).unwrap();
    let snap = s.snapshot().unwrap();
    assert_eq!(snap.runs.len(), 2);
    assert_eq!(snap.runs[1]["due"], "2026-12-04T17:00:00+00:00");
    assert_eq!(snap.runs[1]["status"], "queued");
    s.tick(at("2026-12-05T17:10:00Z"), &mut r).unwrap();
    assert_eq!(
        s.snapshot().unwrap().runs[2]["reason"],
        "A previous occurrence is still pending."
    );
    r.busy = false;
    s.tick(at("2026-12-05T17:10:00Z"), &mut r).unwrap();
    assert_eq!(r.launches.len(), 1);
    assert_eq!(s.snapshot().unwrap().runs[1]["status"], "running");
}

#[test]
fn desktop_clock_going_back_does_not_requeue_a_settled_occurrence() {
    let tmp = tempfile::tempdir().unwrap();
    let s = store(tmp.path());
    s.save(&request(), now(), &[]).unwrap();
    let mut r = Runner::default();
    s.tick(at("2026-12-01T17:00:00Z"), &mut r).unwrap();
    r.observation = Some(observation("complete", false, false));
    s.tick(at("2026-12-01T17:01:00Z"), &mut r).unwrap();
    for clock in [
        "2026-12-01T16:00:00Z",
        "2026-12-01T17:00:00Z",
        "2026-12-01T18:00:00Z",
    ] {
        s.tick(at(clock), &mut r).unwrap();
    }
    assert_eq!(r.launches.len(), 1);
    assert_eq!(s.snapshot().unwrap().runs.len(), 1);
    assert_eq!(
        s.snapshot().unwrap().schedules[request()["id"].as_str().unwrap()]["next_at"],
        "2026-12-02T17:00:00+00:00"
    );
}

#[test]
fn observation_and_single_recovery_keep_original_state_transitions() {
    for (label, obs, status, recovered) in [
        (
            "active",
            Some(observation("thinking", true, false)),
            "running",
            0,
        ),
        (
            "complete",
            Some(observation("complete", false, false)),
            "complete",
            0,
        ),
        (
            "stopped",
            Some(observation("stopped", false, true)),
            "stopped",
            0,
        ),
        (
            "recover",
            Some(observation("paused", false, true)),
            "running",
            1,
        ),
        ("missing", None, "failed", 0),
        (
            "exited",
            Some(observation("failed", false, false)),
            "failed",
            0,
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let s = store(tmp.path());
        s.save(&request(), now(), &[]).unwrap();
        s.action(request()["id"].as_str().unwrap(), "run", now())
            .unwrap();
        let mut r = Runner::default();
        s.tick(now(), &mut r).unwrap();
        r.observation = obs;
        s.tick(now(), &mut r).unwrap();
        assert_eq!(s.snapshot().unwrap().runs[0]["status"], status, "{label}");
        assert_eq!(r.recovered.len(), recovered);
        s.tick(now(), &mut r).unwrap();
        assert_eq!(r.launches.len(), 1);
        assert_eq!(r.recovered.len(), recovered);
        if label == "recover" {
            assert_eq!(s.snapshot().unwrap().runs[0]["status"], "failed");
        }
    }
}

#[test]
fn busy_errors_remain_retryable_and_other_errors_are_bounded() {
    let tmp = tempfile::tempdir().unwrap();
    let s = store(tmp.path());
    s.save(&request(), now(), &[]).unwrap();
    s.action(request()["id"].as_str().unwrap(), "run", now())
        .unwrap();
    let mut r = Runner {
        launch_error: Some("Another chat is using the model".into()),
        ..Runner::default()
    };
    s.tick(now(), &mut r).unwrap();
    assert_eq!(s.snapshot().unwrap().runs[0]["status"], "queued");
    let id = s.snapshot().unwrap().runs[0]["id"].clone();
    r.launch_error = None;
    s.tick(now(), &mut r).unwrap();
    assert_eq!(r.launches.len(), 2);
    assert_eq!(s.snapshot().unwrap().runs[0]["id"], id);
    r.observe_error = Some("Another chat is using the model".into());
    s.tick(now(), &mut r).unwrap();
    assert_eq!(s.snapshot().unwrap().runs[0]["status"], "running");
    r.observe_error = Some("☀".repeat(400));
    s.tick(now(), &mut r).unwrap();
    assert_eq!(s.snapshot().unwrap().runs[0]["status"], "failed");
    assert_eq!(
        s.snapshot().unwrap().runs[0]["reason"]
            .as_str()
            .unwrap()
            .chars()
            .count(),
        350
    );
}

#[test]
fn corrupt_or_linked_state_is_rejected_without_reset() {
    let tmp = tempfile::tempdir().unwrap();
    let s = store(tmp.path());
    s.save(&request(), now(), &[]).unwrap();
    let path = tmp.path().join("schedules/schedules.json");
    let original = std::fs::read(&path).unwrap();
    std::fs::write(&path, b"broken").unwrap();
    assert!(s.list().is_err());
    assert!(s.save(&request(), now(), &[]).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"broken");
    std::fs::write(&path, &original).unwrap();
    let link = tmp.path().join("outside-link");
    std::fs::hard_link(&path, &link).unwrap();
    assert!(s.snapshot().is_err());
    assert_eq!(std::fs::read(&link).unwrap(), original);
    std::fs::remove_file(link).unwrap();
    assert_eq!(s.list().unwrap().len(), 1);
}

#[test]
fn concurrent_desktop_requests_preserve_every_schedule() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("schedules");
    drop(ScheduleStore::open(&root).unwrap());
    let threads: Vec<_> = (0..8)
        .map(|index| {
            let root = root.clone();
            std::thread::spawn(move || {
                let s = ScheduleStore::open(&root).unwrap();
                let mut row = request();
                row["id"] = json!(format!("{index:08x}-0000-4000-8000-000000000001"));
                s.save(&row, now(), &[]).unwrap();
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    assert_eq!(ScheduleStore::open(&root).unwrap().list().unwrap().len(), 8);
}

#[cfg(windows)]
#[test]
fn windows_schedule_lock_identity_stays_pinned_during_dispatch() {
    struct Checked {
        root: PathBuf,
        rejected: bool,
    }
    impl ScheduleRunner for Checked {
        fn busy(&mut self) -> bool {
            false
        }
        fn observe(&mut self, _: &str) -> Result<Option<Observation>, String> {
            Ok(None)
        }
        fn recover(&mut self, _: &str) -> Result<(), String> {
            unreachable!()
        }
        fn launch(&mut self, _: &Value) -> Result<(), String> {
            self.rejected = std::fs::rename(
                self.root.join(".schedules.lock"),
                self.root.join("replaced.lock"),
            )
            .is_err();
            Ok(())
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let s = store(tmp.path());
    s.save(&request(), now(), &[]).unwrap();
    s.action(request()["id"].as_str().unwrap(), "run", now())
        .unwrap();
    let mut checked = Checked {
        root: tmp.path().join("schedules"),
        rejected: false,
    };
    s.tick(now(), &mut checked).unwrap();
    assert!(checked.rejected);
    assert_eq!(s.snapshot().unwrap().runs[0]["status"], "running");
}

struct Loss {
    root: PathBuf,
}
impl ScheduleRunner for Loss {
    fn busy(&mut self) -> bool {
        false
    }
    fn observe(&mut self, _: &str) -> Result<Option<Observation>, String> {
        Ok(None)
    }
    fn recover(&mut self, _: &str) -> Result<(), String> {
        unreachable!()
    }
    fn launch(&mut self, payload: &Value) -> Result<(), String> {
        if std::env::var_os("LOCAL_AI_SCHEDULE_LOSS_AFTER_EFFECT").is_some() {
            private_file(
                &self.root.join("effect.json"),
                &serde_json::to_vec(payload).unwrap(),
            );
        }
        std::process::exit(73)
    }
}

#[test]
fn process_loss_helper() {
    let Some(root) = std::env::var_os("LOCAL_AI_SCHEDULE_LOSS_TEST") else {
        return;
    };
    let root = PathBuf::from(root);
    let s = ScheduleStore::open(&root).unwrap();

    s.tick(now(), &mut Loss { root }).unwrap();
    panic!("Loss fixture did not exit")
}

#[test]
fn durable_launch_intent_reconciles_after_process_loss_without_blind_replay() {
    for after_effect in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("schedules");
        {
            let s = store(tmp.path());
            s.save(&request(), now(), &[]).unwrap();
            s.action(request()["id"].as_str().unwrap(), "run", now())
                .unwrap();
        }
        let mut child = Command::new(std::env::current_exe().unwrap());
        child
            .args(["--exact", "process_loss_helper", "--nocapture"])
            .env("LOCAL_AI_SCHEDULE_LOSS_TEST", &root);
        if after_effect {
            child.env("LOCAL_AI_SCHEDULE_LOSS_AFTER_EFFECT", "1");
        } else {
            child.env_remove("LOCAL_AI_SCHEDULE_LOSS_AFTER_EFFECT");
        }
        assert_eq!(child.status().unwrap().code(), Some(73));
        let s = ScheduleStore::open(&root).unwrap();
        let before = s.snapshot().unwrap();
        assert_eq!(before.runs[0]["status"], "starting");
        let id = before.runs[0]["id"].clone();
        let mut r = Runner::default();
        if after_effect {
            let effect: Value =
                serde_json::from_slice(&std::fs::read(root.join("effect.json")).unwrap()).unwrap();
            assert_eq!(effect, before.runs[0]["payload"]);
            r.observation = Some(observation("thinking", true, false));
        }
        s.tick(now(), &mut r).unwrap();
        assert_eq!(s.snapshot().unwrap().runs[0]["status"], "running");
        assert_eq!(s.snapshot().unwrap().runs[0]["id"], id);
        assert_eq!(r.launches.len(), usize::from(!after_effect));
        if !after_effect {
            assert_eq!(r.launches[0]["request_id"], id);
        }
    }
}

#[test]
fn native_schedule_effects_evidence() {
    let Some(parent) = std::env::var_os("LOCAL_AI_NATIVE_SCHEDULE_EVIDENCE_ROOT") else {
        return;
    };
    let root = PathBuf::from(parent).join(format!("native-schedules-{}", uuid::Uuid::now_v7()));
    private_fs::create_directory(&root).unwrap();
    let s = store(&root);
    s.save(&request(), now(), &[]).unwrap();
    s.action(request()["id"].as_str().unwrap(), "run", now())
        .unwrap();
    let queued = s.snapshot().unwrap();
    private_file(
        &root.join("queued.json"),
        &serde_json::to_vec_pretty(&queued).unwrap(),
    );
    let mut r = Runner::default();
    s.tick(now(), &mut r).unwrap();
    r.observation = Some(observation("complete", false, false));
    s.tick(at("2026-12-01T00:01:00Z"), &mut r).unwrap();
    drop(s);
    let s = ScheduleStore::open(&root.join("schedules")).unwrap();
    let complete = s.snapshot().unwrap();
    private_file(
        &root.join("complete.json"),
        &serde_json::to_vec_pretty(&complete).unwrap(),
    );
    private_file(
        &root.join("launches.json"),
        &serde_json::to_vec_pretty(&r.launches).unwrap(),
    );
    private_file(&root.join("readback.json"),&serde_json::to_vec_pretty(&json!({"scope":"synthetic native schedule component; not live UI/model qualification","execution_os":std::env::consts::OS,"calendar_cases":269,"launches":r.launches.len(),"reopened":true,"installed_state_changed":false,"inference_dispatched":false})).unwrap());
    println!("Native schedule evidence: {}", root.display());
}

#[test]
fn cold_model_activation_keeps_original_schedule_and_does_not_consume_recovery(){
    let tmp=tempfile::tempdir().unwrap();let s=store(tmp.path());
    s.save(&request(),now(),&[]).unwrap();s.action(request()["id"].as_str().unwrap(),"run",now()).unwrap();
    let mut r=Runner::default();s.tick(now(),&mut r).unwrap();
    let id=s.snapshot().unwrap().runs[0]["id"].clone();
    r.observation=Some(observation("waiting_model",false,false));
    for _ in 0..5 {s.tick(now(),&mut r).unwrap();let state=s.snapshot().unwrap();assert_eq!(state.runs[0]["status"],"starting");assert_eq!(state.runs[0]["id"],id);assert_ne!(state.runs[0]["resumed"],true);}
    assert_eq!(r.launches.len(),1);assert!(r.recovered.is_empty());
    r.observation=Some(observation("thinking",true,false));s.tick(now(),&mut r).unwrap();assert_eq!(s.snapshot().unwrap().runs[0]["status"],"running");
    r.observation=Some(observation("complete",false,false));s.tick(now(),&mut r).unwrap();assert_eq!(s.snapshot().unwrap().runs[0]["status"],"complete");assert_eq!(r.launches.len(),1);
}
