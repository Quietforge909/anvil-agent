//! Compatibility registry entry point and legacy Linux inference transport.
use std::{
    io::{self, Read},
    path::Path,
};
#[cfg(unix)]
fn proxy(args: &[String]) -> Result<(), String> {
    use std::path::PathBuf;
    use std::{
        net::Shutdown,
        os::unix::{
            fs::PermissionsExt,
            net::{UnixListener, UnixStream},
        },
    };
    if args.len() != 4 {
        return Err("proxy requires private listener and owner-service sockets".into());
    }
    let listen = PathBuf::from(&args[2]);
    let upstream = PathBuf::from(&args[3]);
    if !listen.is_absolute() || !upstream.is_absolute() || listen == upstream || listen.exists() {
        return Err("Use distinct absolute sockets and an unused listener.".into());
    }
    let server = UnixListener::bind(&listen).map_err(|e| e.to_string())?;
    std::fs::set_permissions(&listen, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| e.to_string())?;
    for stream in server.incoming() {
        let mut client = stream.map_err(|e| e.to_string())?;
        let upstream = upstream.clone();
        std::thread::spawn(move || {
            let Ok(mut engine) = UnixStream::connect(upstream) else {
                return;
            };
            let Ok(mut a) = client.try_clone() else {
                return;
            };
            let Ok(mut b) = engine.try_clone() else {
                return;
            };
            let write = std::thread::spawn(move || {
                let _ = io::copy(&mut a, &mut b);
                let _ = b.shutdown(Shutdown::Write);
            });
            let _ = io::copy(&mut engine, &mut client);
            let _ = client.shutdown(Shutdown::Write);
            let _ = write.join();
        });
    }
    Ok(())
}
fn main() {
    let args = std::env::args_os().collect::<Vec<_>>();
    #[cfg(unix)]
    if args.get(1).is_some_and(|s| s == "proxy") {
        let strings = args
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        if let Err(error) = proxy(&strings) {
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }
    let result = (|| -> Result<serde_json::Value, String> {
        let path = args.get(1).ok_or("Registry directory required")?;
        let mut input = Vec::new();
        io::stdin()
            .take(1_048_577)
            .read_to_end(&mut input)
            .map_err(|e| e.to_string())?;
        local_ai_desktop::agents::execute(Path::new(path), &input)
    })();
    match result {
        Ok(value) => println!("{value}"),
        Err(error) => {
            println!("{}", serde_json::json!({"error":error}));
            std::process::exit(1);
        }
    }
}
