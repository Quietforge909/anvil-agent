//! Actual Windows CPython pipe regression using the production adapter flags.
//! No browser/model/network is started. Explicit pinned artifacts are required.
use std::{io::Write,path::PathBuf,process::{Command,Stdio},os::windows::process::CommandExt};
use local_ai_core::Sha256Digest;
#[test]
#[ignore="requires explicit pinned native Windows Python; executes only a bounded Unicode JSON echo"]
fn isolated_python_json_flags_preserve_unicode_stdin_stdout_and_stderr() {
    let python=PathBuf::from(std::env::var_os("LOCAL_AI_PLAYWRIGHT_PYTHON").expect("explicit admitted Windows Python"));
    let expected:Sha256Digest=std::env::var("LOCAL_AI_PLAYWRIGHT_PYTHON_SHA256").expect("exact admitted executable SHA").parse().unwrap();
    assert_eq!(Sha256Digest::hash(&std::fs::read(&python).unwrap()),expected);
    let sample="Download \u{2b07} caf\u{e9} \u{4e2d}\u{6587} \u{1f681}";
    let script=r#"import json,sys
request=json.loads(sys.stdin.readline())
assert sys.flags.isolated == 1
assert sys.flags.utf8_mode == 1
assert sys.stdin.encoding.lower().replace('-','') == 'utf8'
assert sys.stdout.encoding.lower().replace('-','') == 'utf8'
assert sys.stderr.encoding.lower().replace('-','') == 'utf8'
sys.stderr.write(request['text'])
json.dump({'text':request['text'],'utf8_mode':sys.flags.utf8_mode,'isolated':sys.flags.isolated},sys.stdout,ensure_ascii=False)
sys.stdout.write('\n')
"#;
    let mut command=Command::new(&python);
    command.args(crate::ISOLATED_JSON_PYTHON_FLAGS).arg("-B").arg("-c").arg(script)
        .env_clear().env("SystemRoot",std::env::var_os("SystemRoot").unwrap())
        // -I must ignore this hostile inherited codec; CLI UTF-8 is authority.
        .env("PYTHONIOENCODING","ascii").env("PYTHONUTF8","0")
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).creation_flags(0x08000000);
    let mut child=command.spawn().unwrap();
    child.stdin.take().unwrap().write_all(&serde_json::to_vec(&serde_json::json!({"text":sample})).unwrap()).unwrap();
    // The only input is one finite JSON line; closing the pipe completes it.
    let output=child.wait_with_output().unwrap();
    assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));
    let reply:serde_json::Value=serde_json::from_slice(&output.stdout).unwrap();assert_eq!(reply["text"],sample);
    assert_eq!(reply["utf8_mode"],1);assert_eq!(reply["isolated"],1);assert_eq!(output.stderr,sample.as_bytes());
    println!("actual_windows_python_sha256={expected}; utf8 stdin/stdout/stderr exact; no browser/model launched");
}
