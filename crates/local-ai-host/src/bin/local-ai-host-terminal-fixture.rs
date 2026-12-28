//! Local character-mode fixture for native ConPTY integration checks.
#[cfg(windows)]
fn main() -> std::io::Result<()> {
    use std::{
        env, fs,
        io::{self, Write},
        process::Command,
        thread,
        time::Duration,
    };
    match env::args().nth(1).as_deref() {
        Some("--initialize-console-utf8") => {
            local_ai_host::windows_terminal::initialize_current_console_utf8()?;
        }
        Some("codepage-watch") => {
            let before = local_ai_host::windows_terminal::current_console_codepages();
            println!("WATCH_READY");
            io::stdout().flush()?;
            let mut input = String::new();
            io::stdin().read_line(&mut input)?;
            let after = local_ai_host::windows_terminal::current_console_codepages();
            fs::write(
                "codepages.txt",
                format!("{}/{}\n{}/{}", before.0, before.1, after.0, after.1),
            )?;
        }
        Some("interactive") => {
            let size = local_ai_host::windows_terminal::current_console_size()?;
            fs::write(
                "terminal-context.txt",
                format!(
                    "{}\n{}\n{}",
                    env::current_dir()?.display(),
                    env::var("LOCAL_AI_TERMINAL_VALUE").unwrap_or_default(),
                    env::args().nth(2).unwrap_or_default()
                ),
            )?;
            println!("SIZE1:{} {}", size.0, size.1);
            println!("READY🌟");
            io::stdout().flush()?;
            let mut input = String::new();
            io::stdin().read_line(&mut input)?;
            let size = local_ai_host::windows_terminal::current_console_size()?;
            println!("SIZE2:{} {}", size.0, size.1);
            println!("GOT:{}", input.trim_end_matches(['\r', '\n']));
            io::stdout().flush()?;
        }
        Some("tree") => {
            let marker = env::args().nth(2).unwrap();
            let mut child = Command::new(env::current_exe()?).arg("sleep").spawn()?;
            fs::write(marker, child.id().to_string())?;
            println!("TREE_READY");
            io::stdout().flush()?;
            let _ = child.wait()?;
        }
        Some("sleep") => thread::sleep(Duration::from_secs(60)),
        Some("exit") => {
            println!("EXIT🌟");
            io::stdout().flush()?;
        }
        Some("flood") => {
            for _ in 0..2000 {
                println!("terminal output frame {}", "x".repeat(80));
            }
            println!("FLOOD_END");
            io::stdout().flush()?;
        }
        _ => std::process::exit(2),
    }
    Ok(())
}
#[cfg(not(windows))]
fn main() {}
