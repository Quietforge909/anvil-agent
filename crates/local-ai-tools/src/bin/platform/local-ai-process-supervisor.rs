use local_ai_core::Sha256Digest;
use local_ai_tools::run_durable_process_supervisor;
use std::path::PathBuf;
use std::str::FromStr as _;

pub(super) fn main() {
    let mut arguments = std::env::args_os().skip(1);
    let Some(request_flag) = arguments.next() else {
        fail("missing --request");
    };
    let Some(request_path) = arguments.next() else {
        fail("missing request path");
    };
    let Some(digest_flag) = arguments.next() else {
        fail("missing --sha256");
    };
    let Some(digest) = arguments.next() else {
        fail("missing request digest");
    };
    if request_flag != "--request" || digest_flag != "--sha256" || arguments.next().is_some() {
        fail("invalid arguments");
    }
    let Some(digest) = digest.to_str() else {
        fail("request digest is not UTF-8");
    };
    let digest = Sha256Digest::from_str(digest).unwrap_or_else(|_| fail("invalid request digest"));
    match run_durable_process_supervisor(&PathBuf::from(request_path), digest) {
        Ok(true) => {}
        Ok(false) => std::process::exit(2),
        Err(error) => fail(&error.to_string()),
    }
}

fn fail(message: &str) -> ! {
    eprintln!("durable process supervisor failed: {message}");
    std::process::exit(1)
}
