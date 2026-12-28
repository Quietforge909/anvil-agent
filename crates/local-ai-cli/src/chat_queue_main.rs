//! Compatibility entry point over the desktop-owned prompt queue.
use std::{io::{self, Read}, path::Path};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn main() -> Result<()> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or("Queue database path required")?;
    let mut bytes = Vec::new();
    io::stdin().take(65537).read_to_end(&mut bytes)?;
    if bytes.len() > 65536 {
        return Err("Queue request too large".into());
    }
    let result = local_ai_desktop::chat_queue::execute(Path::new(&path), &bytes)?;
    serde_json::to_writer(io::stdout().lock(), &result)?;
    Ok(())
}
