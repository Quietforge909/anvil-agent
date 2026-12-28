//! Millisecond values that remain exact across the JSON, Rust and Windows bridges.
pub const DEFAULT_PROCESS_TIMEOUT_MS: u64 = 60_000;
pub const MAX_PROCESS_TIMEOUT_MS: u64 = 9_007_199_254_740_991;
pub const MAX_PROCESS_SUPERVISOR_MS: u64 = MAX_PROCESS_TIMEOUT_MS + 120_000;
