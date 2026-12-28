use signal_hook::consts::{SIGINT, SIGTERM};
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Process-wide graceful-termination state for bounded controller loops.
///
/// The first `SIGINT` or `SIGTERM` sets an atomic flag that callers poll at
/// their existing cancellation boundaries. A second matching signal restores
/// the conventional immediate termination behavior so an operator can still
/// stop a wedged cleanup path.
#[derive(Clone)]
pub struct TerminationFlag {
    received: Arc<AtomicBool>,
}

impl TerminationFlag {
    /// Install process-wide handlers before starting worker threads or owned
    /// child processes.
    ///
    /// # Errors
    ///
    /// Returns an operating-system error when either signal handler cannot be
    /// installed. The caller must fail before launching consequential work.
    pub fn install() -> io::Result<Self> {
        let received = Arc::new(AtomicBool::new(false));
        for signal in [SIGINT, SIGTERM] {
            signal_hook::flag::register_conditional_default(signal, Arc::clone(&received))?;
            signal_hook::flag::register(signal, Arc::clone(&received))?;
        }
        Ok(Self { received })
    }

    /// Whether a graceful termination signal has been observed.
    #[must_use]
    pub fn received(&self) -> bool {
        self.received.load(Ordering::Relaxed)
    }
}
