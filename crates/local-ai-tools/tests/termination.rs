#![cfg(unix)]

use local_ai_tools::TerminationFlag;
use signal_hook::consts::SIGTERM;
use std::thread;
use std::time::{Duration, Instant};

#[test]
fn first_termination_signal_becomes_a_polled_cancellation() {
    let termination = TerminationFlag::install().expect("install termination handlers");
    signal_hook::low_level::raise(SIGTERM).expect("raise SIGTERM");
    let deadline = Instant::now() + Duration::from_secs(1);
    while !termination.received() && Instant::now() < deadline {
        thread::yield_now();
    }
    assert!(termination.received());
}
