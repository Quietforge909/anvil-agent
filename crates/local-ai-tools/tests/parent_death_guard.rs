#![cfg(target_os = "linux")]

use rustix::process::{Pid, Signal, kill_process_group, test_kill_process};
use std::fs;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

#[test]
#[ignore = "exact-host user-systemd and util-linux parent-death qualification"]
fn setpriv_guard_survives_scope_exec_and_kills_runtime_leader() {
    let state = tempfile::tempdir().expect("fixture state");
    let unit = format!("local-ai-pdeath-test-{}", std::process::id());
    let script = r#"
set -eu
/usr/bin/setpriv --pdeathsig=KILL /usr/bin/systemd-run \
  --user --scope --collect --quiet --unit="$2" \
  /bin/bash -c 'printf "%s\n" "$$" > "$1/leader.pid"; exec /bin/sleep 300' \
  local-ai-pdeath "$1" &
iteration=0
while [ "$iteration" -lt 500 ] && [ ! -s "$1/leader.pid" ]; do
  /bin/sleep 0.01
  iteration=$((iteration + 1))
done
test -s "$1/leader.pid"
"#;
    let status = Command::new("/bin/bash")
        .args(["-c", script, "local-ai-parent-fixture"])
        .arg(state.path())
        .arg(&unit)
        .status()
        .expect("run intermediary parent");
    assert!(status.success());

    let raw_pid = fs::read_to_string(state.path().join("leader.pid"))
        .expect("leader identity")
        .trim()
        .parse::<i32>()
        .expect("numeric leader identity");
    let pid = Pid::from_raw(raw_pid).expect("positive leader identity");
    let deadline = Instant::now() + Duration::from_secs(5);
    while test_kill_process(pid).is_ok() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    if test_kill_process(pid).is_ok() {
        let _ = kill_process_group(pid, Signal::KILL);
        panic!("parent death left runtime leader {pid} alive");
    }

    let unit_state = Command::new("/usr/bin/systemctl")
        .args(["--user", "is-active", &format!("{unit}.scope")])
        .output()
        .expect("inspect transient scope");
    assert_eq!(
        String::from_utf8_lossy(&unit_state.stdout).trim(),
        "inactive"
    );
}
