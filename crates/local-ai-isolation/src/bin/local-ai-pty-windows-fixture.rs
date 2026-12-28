//! Process fixture for real ConPTY input/output, supervision and descendant tests.
#[cfg(windows)]
fn main() {
    use std::{
        io::{self, IsTerminal, Write},
        process::Command,
        time::Duration,
    };
    let mut args = std::env::args_os().skip(1);
    let mode = args.next().unwrap_or_default();
    match mode.to_str().unwrap_or_default() {
        "--initialize-console-utf8" => {
            local_ai_host::windows_terminal::initialize_current_console_utf8().unwrap();
        }
        "identity" => {
            println!("PID:{}", std::process::id());
            println!(
                "ARGS:{}",
                serde_json::to_string(&std::env::args().skip(1).collect::<Vec<_>>()).unwrap()
            );
        }
        "interactive" => {
            println!(
                "TTY:{}:{}:{}",
                io::stdin().is_terminal(),
                io::stdout().is_terminal(),
                io::stderr().is_terminal()
            );
            let (rows, columns) = local_ai_host::windows_terminal::current_console_size().unwrap();
            println!("SIZE1:{rows} {columns}");
            println!("READY");
            io::stdout().flush().unwrap();
            let mut line = String::new();
            io::stdin().read_line(&mut line).unwrap();
            let (rows, columns) = local_ai_host::windows_terminal::current_console_size().unwrap();
            println!("SIZE2:{rows} {columns}");
            println!("GOT:{}", line.trim_end_matches(['\r', '\n']));
            eprintln!("ERR-MERGED");
        }
        "hold" => {
            println!("READY");
            io::stdout().flush().unwrap();
            std::thread::sleep(Duration::from_secs(30));
        }
        "tree" => {
            let marker = args.next().unwrap();
            let mut child = Command::new(std::env::current_exe().unwrap())
                .arg("delayed-marker")
                .arg(&marker)
                .spawn()
                .unwrap();
            std::fs::write(
                std::path::Path::new(&marker).with_extension("pid"),
                child.id().to_string(),
            )
            .unwrap();
            println!("READY");
            io::stdout().flush().unwrap();
            let _ = child.wait();
        }
        "delayed-marker" => {
            let marker = args.next().unwrap();
            std::thread::sleep(Duration::from_millis(900));
            std::fs::write(marker, b"survived").unwrap();
        }
        "capture" => {
            let mut out = io::stdout().lock();
            out.write_all(&vec![b'x'; 8000]).unwrap();
            out.write_all(b"\r\nTAIL-MARKER\r\n").unwrap();
            out.flush().unwrap();
        }
        _ => std::process::exit(2),
    }
}
#[cfg(not(windows))]
fn main() {}
