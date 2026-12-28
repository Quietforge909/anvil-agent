//! Compatibility entry point over desktop-owned team state.
use std::{
    io::{self, Read},
    path::Path,
};
fn main() {
    let result = (|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
        let path = std::env::args_os()
            .nth(1)
            .ok_or("Team database path required")?;
        let mut input = Vec::new();
        io::stdin().take(131_073).read_to_end(&mut input)?;
        local_ai_desktop::teams::execute(Path::new(&path), &input)
    })();
    match result {
        Ok(value) => println!("{value}"),
        Err(error) => {
            println!("{}", serde_json::json!({"error":error.to_string()}));
            std::process::exit(1);
        }
    }
}
