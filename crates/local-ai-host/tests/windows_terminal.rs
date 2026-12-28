#![cfg(windows)]
use local_ai_host::windows_terminal::{WindowsTerminal, WindowsTerminalSpec};
use std::os::windows::process::CommandExt as _;
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs, io,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

fn spec(root: &Path, mode: &str) -> WindowsTerminalSpec {
    let system_root = std::env::var_os("SystemRoot").unwrap();
    WindowsTerminalSpec {
        program: PathBuf::from(env!("CARGO_BIN_EXE_local-ai-host-terminal-fixture"))
            .canonicalize()
            .unwrap(),
        arguments: vec![mode.into()],
        environment: BTreeMap::from([("SystemRoot".into(), system_root)]),
        current_directory: root.canonicalize().unwrap(),
        rows: 24,
        columns: 80,
    }
}
fn start(spec: &WindowsTerminalSpec) -> (WindowsTerminal, Arc<Mutex<Vec<u8>>>) {
    let bytes = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&bytes);
    let terminal = WindowsTerminal::spawn(spec, move |chunk| {
        sink.lock().unwrap().extend_from_slice(chunk);
        Ok(())
    })
    .unwrap();
    (terminal, bytes)
}
fn wait_text(bytes: &Arc<Mutex<Vec<u8>>>, needle: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if String::from_utf8_lossy(&bytes.lock().unwrap()).contains(needle) {
            return;
        }
        thread::sleep(Duration::from_millis(5));
    }
    panic!(
        "Missing {needle:?}: {}",
        String::from_utf8_lossy(&bytes.lock().unwrap())
    );
}
fn assert_exited(marker: &Path) {
    let id = fs::read_to_string(marker).unwrap();
    let program = local_ai_host::windows_text::system_directory()
        .unwrap()
        .join("tasklist.exe");
    let output = Command::new(program)
        .args(["/FI", &format!("PID eq {id}"), "/FO", "CSV", "/NH"])
        .creation_flags(0x08000000)
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains(&format!("\",\"{id}\",")),
        "descendant still running"
    );
}
#[test]
fn real_console_reads_unicode_input_and_observes_resize_and_native_context() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("terminal project Ω");
    fs::create_dir(&root).unwrap();
    let mut request = spec(&root, "interactive");
    request.environment.insert(
        OsString::from("LOCAL_AI_TERMINAL_VALUE"),
        OsString::from("value 🌟"),
    );
    request.arguments.push("argument Ω with spaces".into());
    let (mut terminal, bytes) = start(&request);
    wait_text(&bytes, "SIZE1:24 80");
    wait_text(&bytes, "READY🌟");
    terminal.resize(40, 120).unwrap();
    terminal.write_input("hello 🌟\r".as_bytes()).unwrap();
    assert_eq!(terminal.wait(Duration::from_secs(10)).unwrap(), Some(0));
    terminal.close().unwrap();
    let output = bytes.lock().unwrap();
    let output = String::from_utf8(output.clone()).unwrap();
    assert!(output.contains("SIZE2:40 120"), "{output}");
    assert!(output.contains("GOT:hello 🌟"), "{output}");
    let saved = fs::read_to_string(root.join("terminal-context.txt")).unwrap();
    let (cwd, payload) = saved.split_once('\n').unwrap();
    assert_eq!(
        Path::new(cwd).canonicalize().unwrap(),
        root.canonicalize().unwrap()
    );
    assert_eq!(payload, "value 🌟\nargument Ω with spaces");
    assert_eq!(terminal.try_wait().unwrap(), Some(0));
    terminal.close().unwrap();
}
#[test]
fn cancellation_and_drop_close_the_exact_descendant_tree() {
    for explicit in [true, false] {
        let root = tempfile::tempdir().unwrap();
        let marker = root.path().join("child.pid");
        let mut request = spec(root.path(), "tree");
        request.arguments.push(marker.as_os_str().to_owned());
        let (mut terminal, bytes) = start(&request);
        wait_text(&bytes, "TREE_READY");
        if explicit {
            terminal.terminate(Duration::from_secs(5)).unwrap();
            assert!(terminal.try_wait().unwrap().is_some());
        } else {
            drop(terminal);
        }
        assert_exited(&marker);
    }
}
#[test]
fn normal_exit_retains_final_utf8_frames_and_status() {
    let root = tempfile::tempdir().unwrap();
    let (mut terminal, bytes) = start(&spec(root.path(), "exit"));
    assert_eq!(terminal.wait(Duration::from_secs(10)).unwrap(), Some(0));
    terminal.close().unwrap();
    assert!(
        String::from_utf8(bytes.lock().unwrap().clone())
            .unwrap()
            .contains("EXIT🌟")
    );
    assert_eq!(terminal.try_wait().unwrap(), Some(0));
}
#[test]
fn sink_error_still_drains_before_close_and_is_reported() {
    let root = tempfile::tempdir().unwrap();
    let mut terminal = WindowsTerminal::spawn(&spec(root.path(), "flood"), |_| {
        Err(io::Error::other("sink declined"))
    })
    .unwrap();
    assert_eq!(terminal.wait(Duration::from_secs(10)).unwrap(), Some(0));
    assert_eq!(terminal.close().unwrap_err().to_string(), "sink declined");
    terminal.close().unwrap();
}
#[test]
fn failed_process_creation_closes_console_without_a_reader_deadlock() {
    let root = tempfile::tempdir().unwrap();
    let mut request = spec(root.path(), "exit");
    // A real existing non-PE image reaches CreateProcessW after ConPTY is
    // allocated. A missing file alone would only test prelaunch path checking.
    let invalid_image = root.path().join("invalid-image.exe");
    fs::write(&invalid_image, b"not a Windows executable").unwrap();
    request.program = invalid_image;
    let started = Instant::now();
    let error = match WindowsTerminal::spawn(&request, |_| Ok(())) {
        Ok(_) => panic!("An invalid image must not start"),
        Err(error) => error,
    };
    assert!(matches!(error.raw_os_error(), Some(193 | 216)), "{error}");
    assert!(started.elapsed() < Duration::from_secs(5));
    request.program = root.path().join("missing.exe");
    assert!(WindowsTerminal::spawn(&request, |_| Ok(())).is_err());
}
#[test]
fn invalid_native_dimensions_fail_before_launch() {
    let root = tempfile::tempdir().unwrap();
    for (rows, columns) in [(0, 80), (24, 0), (u16::MAX, 80)] {
        let mut request = spec(root.path(), "exit");
        request.rows = rows;
        request.columns = columns;
        assert!(WindowsTerminal::spawn(&request, |_| Ok(())).is_err());
    }
}

#[test]
fn private_initializer_preserves_powershell_utf8_without_mutating_other_consoles() {
    let root = tempfile::tempdir().unwrap();
    let watch_root = root.path().join("watch");
    fs::create_dir(&watch_root).unwrap();
    let (mut watcher, watch_output) = start(&spec(&watch_root, "codepage-watch"));
    wait_text(&watch_output, "WATCH_READY");
    let host_before = local_ai_host::windows_terminal::current_console_codepages();
    let work = root.path().join("initialized Ω");
    fs::create_dir(&work).unwrap();
    let mut request = spec(&work, "unused");
    let helper = request.program.clone();
    request.program = local_ai_host::windows_text::system_directory()
        .unwrap()
        .join("WindowsPowerShell/v1.0/powershell.exe")
        .canonicalize()
        .unwrap();
    request.arguments=vec!["-NoLogo".into(),"-NoProfile".into(),"-Command".into(),
        r#"Write-Output 'INIT_READY'; $line=[Console]::ReadLine(); [IO.File]::WriteAllText('ps-input.txt',([Console]::InputEncoding.CodePage.ToString()+'/'+[Console]::OutputEncoding.CodePage.ToString()+"`n"+$line)); [IO.File]::WriteAllText('ps-pid.txt',$PID.ToString()); [IO.File]::WriteAllText('ps-args.txt',[string]::Join("`n",[Environment]::GetCommandLineArgs()))"#.into()];
    let bytes = Arc::new(Mutex::new(Vec::new()));
    let output = Arc::clone(&bytes);
    let mut terminal = WindowsTerminal::spawn_with_initializer(
        &request,
        &helper,
        Duration::from_secs(10),
        move |chunk| {
            output.lock().unwrap().extend_from_slice(chunk);
            Ok(())
        },
    )
    .unwrap();
    wait_text(&bytes, "INIT_READY");
    terminal.write_input("hello Ω🌟\r".as_bytes()).unwrap();
    assert_eq!(terminal.wait(Duration::from_secs(10)).unwrap(), Some(0));
    terminal.close().unwrap();
    assert_eq!(
        fs::read_to_string(work.join("ps-input.txt")).unwrap(),
        "65001/65001\nhello Ω🌟"
    );
    assert_eq!(
        fs::read_to_string(work.join("ps-pid.txt")).unwrap(),
        terminal.process_id().to_string()
    );
    let host_after = local_ai_host::windows_terminal::current_console_codepages();
    assert_eq!(host_after, host_before);
    let actual_args = fs::read_to_string(work.join("ps-args.txt")).unwrap();
    let mut actual_args = actual_args.split('\n');
    assert_eq!(
        Path::new(actual_args.next().unwrap())
            .canonicalize()
            .unwrap(),
        request.program
    );
    assert_eq!(
        actual_args.collect::<Vec<_>>(),
        request
            .arguments
            .iter()
            .map(|s| s.to_str().unwrap())
            .collect::<Vec<_>>()
    );
    watcher.write_input(b"done\r").unwrap();
    assert_eq!(watcher.wait(Duration::from_secs(10)).unwrap(), Some(0));
    watcher.close().unwrap();
    let codepages = fs::read_to_string(watch_root.join("codepages.txt")).unwrap();
    let (before, after) = codepages.split_once('\n').unwrap();
    assert_eq!(before, after, "Another active console's encoding changed");
    if let Some(parent) = std::env::var_os("LOCAL_AI_NATIVE_CONPTY_EVIDENCE_ROOT") {
        let suffix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let target = PathBuf::from(parent).join(format!(
            "native-private-console-{}-{suffix}",
            std::process::id()
        ));
        local_ai_host::private_fs::create_directory(&target).unwrap();
        for name in ["ps-input.txt", "ps-pid.txt", "ps-args.txt"] {
            fs::copy(work.join(name), target.join(name)).unwrap();
        }
        fs::copy(
            watch_root.join("codepages.txt"),
            target.join("watcher-codepages.txt"),
        )
        .unwrap();
        fs::write(
            target.join("host-codepages.txt"),
            format!(
                "{}/{}\n{}/{}",
                host_before.0, host_before.1, host_after.0, host_after.1
            ),
        )
        .unwrap();
        fs::write(target.join("output.vt"), &*bytes.lock().unwrap()).unwrap();
        fs::write(
            target.join("watcher-output.vt"),
            &*watch_output.lock().unwrap(),
        )
        .unwrap();
        fs::write(
            target.join("requested-argv.txt"),
            std::iter::once(
                local_ai_host::shell_path(&request.program)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned(),
            )
            .chain(
                request
                    .arguments
                    .iter()
                    .map(|s| s.to_string_lossy().into_owned()),
            )
            .collect::<Vec<_>>()
            .join("\n"),
        )
        .unwrap();
        fs::write(target.join("scope.txt"),"Native ConPTY component initializer/real PowerShell proof only; no full desktop or model qualification.\n").unwrap();
        println!("Private console initializer evidence: {}", target.display());
    }
}
