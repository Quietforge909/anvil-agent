#![cfg(target_os = "linux")]

use local_ai_core::Sha256Digest;
use rustix::process::{Pid, Signal, kill_process};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const BINARY: &str = env!("CARGO_BIN_EXE_local-ai-comparison-runner");

struct Fixture {
    _temporary: tempfile::TempDir,
    plan: PathBuf,
    run: PathBuf,
}

impl Fixture {
    fn new(cells: Vec<Value>) -> Self {
        let cells = Value::Array(cells);
        let temporary = tempfile::tempdir().unwrap();
        let plan = temporary.path().join("plan.json");
        let run = temporary.path().join("run");
        fs::write(
            &plan,
            serde_json::to_vec(&json!({
                "schema":"local-ai.comparison-execution-plan.v1", "name":"runner controls",
                "required_inputs":[], "cells":cells
            }))
            .unwrap(),
        )
        .unwrap();
        Self {
            _temporary: temporary,
            plan,
            run,
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(BINARY);
        command
            .args([&self.plan, &self.run])
            .env("COMPARISON_UNRELATED_PARENT_VALUE", "must not inherit");
        command
    }

    fn execute(&self, exit_code: i32) -> Value {
        let output = self.command().output().unwrap();
        assert_output(&output, exit_code);
        read(&self.run.join("summary.json"))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Failure cleanup is limited to the random unit names in this test's
        // private receipt. Successful execution already stops all its units.
        let path = self.run.join("state.json");
        if let Ok(bytes) = fs::read(path)
            && let Ok(state) = serde_json::from_slice::<Value>(&bytes)
            && let Some(rows) = state["rows"].as_array()
        {
            for row in rows {
                let active = if row["state"] == "active" {
                    &row["receipt"]
                } else {
                    &row["receipt"]["active"]
                };
                if let Some(unit) = active["unit"].as_str() {
                    let _ = Command::new("/usr/bin/systemctl")
                        .args(["--user", "stop", "--", unit])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                    let _ = Command::new("/usr/bin/systemctl")
                        .args(["--user", "reset-failed", "--", unit])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                }
            }
        }
    }
}

fn assert_output(output: &Output, expected: i32) {
    assert_eq!(
        output.status.code(),
        Some(expected),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn read(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn unavailable(id: &str) -> Value {
    json!({"id":id,"platform":id,"timeout_seconds":1,
        "execution":{"status":"unavailable","reason":"fixture adapter is not admitted"}})
}

fn python(id: &str, script: &str, seconds: u64) -> Value {
    let executable = Path::new("/usr/bin/python3").canonicalize().unwrap();
    json!({"id":id,"platform":id,"timeout_seconds":seconds,
    "execution":{"status":"ready","command":{
        "program":{"path":executable,"sha256":Sha256Digest::hash(&fs::read(&executable).unwrap())},
        "arguments":["-c",script],"working_directory":"/tmp","environment":{}
    }}})
}

fn outcome(summary: &Value, index: usize) -> &Value {
    &summary["rows"][index]["progress"]["receipt"]["outcome"]
}

fn wait_until(mut condition: impl FnMut() -> bool) {
    let started = Instant::now();
    while !condition() {
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "fixture readiness timed out"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn active_fixture(fixture: &Fixture) -> Child {
    let child = fixture
        .command()
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_until(|| fixture.run.join("cells/first/started").exists());
    child
}

const START: &str = "import os,pathlib,time\np=pathlib.Path(os.environ['LOCAL_AI_COMPARISON_CELL_DIR'])\nwith (p/'started').open('a') as f: f.write('once\\n')\n";

#[test]
fn unavailable_rows_continue_and_resume_preserves_results_and_plan_identity() {
    let fixture = Fixture::new(vec![unavailable("first"), unavailable("second")]);
    let first = fixture.execute(1);
    assert_eq!(first["finished"], 2);
    assert_eq!(first["complete"], true);
    assert_eq!(outcome(&first, 0), "unavailable");
    assert_eq!(outcome(&first, 1), "unavailable");
    assert_eq!(first["benchmark_verdict"], "not_evaluated_by_runner");
    let state = fs::read(fixture.run.join("state.json")).unwrap();
    assert_eq!(fixture.execute(1), first);
    assert_eq!(fs::read(fixture.run.join("state.json")).unwrap(), state);
    let mut changed = read(&fixture.plan);
    changed["cells"][0]["timeout_seconds"] = json!(2);
    fs::write(&fixture.plan, serde_json::to_vec(&changed).unwrap()).unwrap();
    assert_output(&fixture.command().output().unwrap(), 2);
    assert_eq!(fs::read(fixture.run.join("state.json")).unwrap(), state);
}

#[test]
fn malformed_plan_is_rejected_before_a_queue_can_start() {
    let fixture = Fixture::new(vec![unavailable("duplicate"), unavailable("duplicate")]);
    assert_output(&fixture.command().output().unwrap(), 2);
    assert!(!fixture.run.exists());
}

#[test]
#[ignore = "requires live user systemd; no inference"]
fn failure_timeout_missing_executable_and_success_all_reach_terminal_results() {
    let failure = python(
        "failure",
        "import sys; print('failure evidence'); sys.exit(7)",
        5,
    );
    let timeout = python(
        "timeout",
        "import subprocess,signal,time\nsignal.signal(signal.SIGTERM,signal.SIG_IGN)\np=subprocess.Popen(['/usr/bin/sleep','30'])\nprint(p.pid,flush=True)\ntime.sleep(30)",
        1,
    );
    let mut missing = python("missing", "pass", 5);
    missing["execution"]["command"]["program"]["path"] =
        json!("/definitely-missing-comparison-control");
    let script = "import json,os,sys\nprint(json.dumps({'literal':sys.argv[1],'environment':dict(os.environ),'passed':False}))";
    let mut success = python("success", script, 5);
    let literal = "$HOME ${HOME} $(touch SHOULD_NOT_EXIST) `touch SHOULD_NOT_EXIST` %n \"quoted\"\nsecond line";
    success["execution"]["command"]["arguments"]
        .as_array_mut()
        .unwrap()
        .push(json!(literal));
    let fixture = Fixture::new(vec![failure, timeout, missing, success]);
    let summary = fixture.execute(1);
    assert_eq!(summary["finished"], 4);
    assert_eq!(outcome(&summary, 0), "failed");
    assert_eq!(summary["rows"][0]["progress"]["receipt"]["exit_code"], 7);
    assert_eq!(outcome(&summary, 1), "timed_out");
    assert_eq!(outcome(&summary, 2), "infrastructure_error");
    assert_eq!(outcome(&summary, 3), "completed");
    for row in summary["rows"].as_array().unwrap() {
        assert!(row["progress"]["receipt"]["cleanup_error"].is_null());
    }
    let descendant = fs::read_to_string(fixture.run.join("cells/timeout/stdout.log")).unwrap();
    assert!(!Path::new(&format!("/proc/{}", descendant.trim())).exists());
    let data = read(&fixture.run.join("cells/success/stdout.log"));
    assert_eq!(data["literal"], literal);
    assert!(
        data["environment"]
            .get("COMPARISON_UNRELATED_PARENT_VALUE")
            .is_none()
    );
    assert_eq!(data["passed"], false);
    assert_eq!(summary["benchmark_verdict"], "not_evaluated_by_runner");
    let retained = fs::read(fixture.run.join("state.json")).unwrap();
    fixture.execute(1);
    assert_eq!(fs::read(fixture.run.join("state.json")).unwrap(), retained);
    fs::write(
        fixture.run.join("cells/failure/stdout.log"),
        "changed evidence",
    )
    .unwrap();
    assert_output(&fixture.command().output().unwrap(), 2);
}

#[test]
#[ignore = "requires live user systemd; no inference"]
fn killed_runner_adopts_active_attempt_without_duplicate_execution() {
    let fixture = Fixture::new(vec![
        python("first", &format!("{START}time.sleep(3)"), 10),
        python("second", "print('next')", 5),
    ]);
    let mut child = active_fixture(&fixture);
    // A second observer cannot become a competing writer for this same queue.
    assert_output(&fixture.command().output().unwrap(), 2);
    child.kill().unwrap();
    child.wait().unwrap();
    let summary = fixture.execute(0);
    assert_eq!(outcome(&summary, 0), "completed");
    assert_eq!(outcome(&summary, 1), "completed");
    assert_eq!(
        fs::read_to_string(fixture.run.join("cells/first/started")).unwrap(),
        "once\n"
    );
}

#[test]
#[ignore = "requires live user systemd; no inference"]
fn service_timeout_survives_runner_death_and_successor_still_runs() {
    let fixture = Fixture::new(vec![
        python("first", &format!("{START}time.sleep(30)"), 1),
        python("second", "print('next')", 5),
    ]);
    let mut child = active_fixture(&fixture);
    child.kill().unwrap();
    child.wait().unwrap();
    std::thread::sleep(Duration::from_secs(2));
    let active = read(&fixture.run.join("state.json"));
    let unit = active["rows"][0]["receipt"]["unit"].as_str().unwrap();
    let observed = Command::new("/usr/bin/systemctl")
        .args(["--user", "show", "--property=Result", "--", unit])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&observed.stdout).contains("Result=timeout"));
    let summary = fixture.execute(1);
    assert_eq!(outcome(&summary, 0), "timed_out");
    assert_eq!(outcome(&summary, 1), "completed");
}

#[test]
#[ignore = "requires live user systemd; no inference"]
fn owner_interrupt_stops_current_attempt_then_resume_runs_remaining_cells() {
    let fixture = Fixture::new(vec![
        python("first", &format!("{START}time.sleep(30)"), 40),
        python("second", "print('next')", 5),
    ]);
    let mut child = active_fixture(&fixture);
    kill_process(Pid::from_child(&child), Signal::TERM).unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(130));
    let paused = read(&fixture.run.join("summary.json"));
    assert_eq!(outcome(&paused, 0), "interrupted");
    assert_eq!(paused["rows"][1]["progress"]["state"], "pending");
    let summary = fixture.execute(1);
    assert_eq!(outcome(&summary, 1), "completed");
    assert_eq!(
        fs::read_to_string(fixture.run.join("cells/first/started")).unwrap(),
        "once\n"
    );
}

#[test]
#[ignore = "requires live user systemd; no inference"]
fn completed_service_cleans_descendants_and_retains_exit_without_the_runner() {
    let script = "import os,pathlib,subprocess,time\np=pathlib.Path(os.environ['LOCAL_AI_COMPARISON_CELL_DIR'])\nchild=subprocess.Popen(['/usr/bin/sleep','30'])\n(p/'descendant').write_text(str(child.pid))\n(p/'started').write_text('once\\n')\ntime.sleep(1)";
    let fixture = Fixture::new(vec![
        python("first", script, 10),
        python("second", "print('next')", 5),
    ]);
    let mut child = active_fixture(&fixture);
    child.kill().unwrap();
    child.wait().unwrap();
    let pid = fs::read_to_string(fixture.run.join("cells/first/descendant")).unwrap();
    wait_until(|| fixture.run.join("cells/first/terminal.json").exists());
    wait_until(|| !Path::new(&format!("/proc/{pid}")).exists());
    let summary = fixture.execute(0);
    assert_eq!(outcome(&summary, 0), "completed");
    assert_eq!(outcome(&summary, 1), "completed");
}
