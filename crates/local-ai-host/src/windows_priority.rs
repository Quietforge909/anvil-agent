//! Truthful current-thread priority reduction for retained CPU worker receipts.
use std::io;
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, GetThreadPriority, SetThreadPriority,
    THREAD_PRIORITY_BELOW_NORMAL,
};

// Win32 GetThreadPriority documents MAXLONG as its failure sentinel.
const THREAD_PRIORITY_ERROR_RETURN: i32 = i32::MAX;

/// Lower only the calling thread. Already lower priorities are preserved.
/// Success requires native readback; no process-wide priority is changed.
pub fn lower_current_thread_priority() -> io::Result<()> {
    // SAFETY: GetCurrentThread returns a pseudo-handle for this live thread;
    // Get/SetThreadPriority borrow it synchronously and require no allocation.
    unsafe {
        let thread = GetCurrentThread();
        let before = GetThreadPriority(thread);
        if before == THREAD_PRIORITY_ERROR_RETURN {
            return Err(io::Error::last_os_error());
        }
        if before > THREAD_PRIORITY_BELOW_NORMAL
            && SetThreadPriority(thread, THREAD_PRIORITY_BELOW_NORMAL) == 0 {
            return Err(io::Error::last_os_error());
        }
        let after = GetThreadPriority(thread);
        if after == THREAD_PRIORITY_ERROR_RETURN {
            return Err(io::Error::last_os_error());
        }
        if after > THREAD_PRIORITY_BELOW_NORMAL || after > before {
            return Err(io::Error::other("Native worker priority readback was not lowered"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn current_priority() -> i32 {
        // SAFETY: synchronously query the current live thread pseudo-handle.
        unsafe { GetThreadPriority(GetCurrentThread()) }
    }

    #[test]
    fn reduction_is_verified_idempotent_and_does_not_change_parent_thread() {
        let parent_before = current_priority();
        assert_ne!(parent_before, THREAD_PRIORITY_ERROR_RETURN);
        std::thread::spawn(|| {
            let before = current_priority();
            lower_current_thread_priority().unwrap();
            let after = current_priority();
            assert!(after <= THREAD_PRIORITY_BELOW_NORMAL && after <= before);
            lower_current_thread_priority().unwrap();
            assert_eq!(current_priority(), after);
        }).join().unwrap();
        assert_eq!(current_priority(), parent_before);
    }

    #[test]
    fn existing_lower_priority_is_preserved() {
        std::thread::spawn(|| {
            // SAFETY: lower this dedicated test thread only, never the process.
            assert_ne!(unsafe { SetThreadPriority(GetCurrentThread(), -2) }, 0);
            let before = current_priority();
            lower_current_thread_priority().unwrap();
            assert_eq!(current_priority(), before);
        }).join().unwrap();
    }
}
