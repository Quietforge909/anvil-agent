//! Local fixture for the native Windows bounded-command integration checks.
#[cfg(windows)]
fn main() -> std::io::Result<()> {
    use std::{
        env, fs,
        io::{self, Read, Write},
        process::{Command, Stdio},
        thread,
        time::Duration,
    };
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("capture") => {
            io::stdout().write_all(&vec![b'x'; 5000])?;
            io::stdout().write_all(b"TAIL")?;
            io::stderr().write_all(b"error-end")?;
        }
        Some("gate") => {
            io::stderr().write_all(b"diagnostic\n")?;
            io::stderr().flush()?;
            io::stdout().write_all(b"LOCAL_READY\n")?;
            io::stdout().flush()?;
            let mut gate = String::new();
            io::stdin().read_to_string(&mut gate)?;
            if gate != "GO\n" {
                std::process::exit(4);
            }
            io::stdout().write_all(b"released\n")?;
        }
        Some("context") => {
            fs::write(
                "native-context.txt",
                format!(
                    "{}\n{}\n{}",
                    env::current_dir()?.display(),
                    env::var("LOCAL_AI_BOUNDED_VALUE").unwrap_or_default(),
                    args.next().unwrap_or_default()
                ),
            )?;
        }
        Some("descendant") => {
            fs::write(
                args.next().expect("descendant marker"),
                std::process::id().to_string(),
            )?;
            thread::sleep(Duration::from_secs(60));
        }
        Some("tree") | Some("tree-exit") => {
            let exit = env::args().nth(1).as_deref() == Some("tree-exit");
            let marker = args.next().expect("marker path");
            let mut descendant = Command::new(env::current_exe()?)
                .args(["descendant", &marker])
                .stdin(Stdio::null())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .spawn()?;
            while !std::path::Path::new(&marker).is_file() {
                thread::sleep(Duration::from_millis(5));
            }
            io::stdout().write_all(b"LOCAL_READY\n")?;
            io::stdout().flush()?;
            if !exit {
                let _ = descendant.wait()?;
            }
        }
        Some("sleep") => thread::sleep(Duration::from_secs(60)),
        _ => std::process::exit(2),
    }
    Ok(())
}
#[cfg(not(windows))]
fn main() {}
