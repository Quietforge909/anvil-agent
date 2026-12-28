//! Compatibility entry point over the desktop-owned connector registry.
use std::{
    io::{self, Read},
    path::Path,
};
fn main() {
    let result = (|| -> Result<serde_json::Value, String> {
        let path = std::env::args_os()
            .nth(1)
            .ok_or("Registry directory required")?;
        let mut input = Vec::new();
        io::stdin()
            .take(256 * 1024 + 1)
            .read_to_end(&mut input)
            .map_err(|e| e.to_string())?;
        local_ai_desktop::connectors::execute(Path::new(&path), &input)
    })();
    match result {
        Ok(value) => println!("{value}"),
        Err(error) => {
            println!("{}", serde_json::json!({"error":error}));
            std::process::exit(1);
        }
    }
}
