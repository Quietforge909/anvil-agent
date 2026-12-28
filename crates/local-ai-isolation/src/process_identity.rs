use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use std::fs::{self, File};
use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use thiserror::Error;

const MAX_PROC_FILE_BYTES: u64 = 1024 * 1024;
const ZERO_TIMEOUT: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 0,
};

pub(crate) struct ProcessGuard {
    process_id: u32,
    start_time_ticks: u64,
    pidfd: OwnedFd,
}

impl ProcessGuard {
    pub(crate) fn open(process_id: u32) -> Result<Self, ProcessIdentityError> {
        let raw_pid = i32::try_from(process_id)
            .ok()
            .and_then(Pid::from_raw)
            .ok_or(ProcessIdentityError::InvalidProcessId)?;
        let pidfd = pidfd_open(raw_pid, PidfdFlags::empty()).map_err(|source| {
            ProcessIdentityError::OpenPidfd {
                source: std::io::Error::from_raw_os_error(source.raw_os_error()),
            }
        })?;
        let guard = Self {
            process_id,
            start_time_ticks: read_process_start_time(process_id)?,
            pidfd,
        };
        guard.checkpoint()?;
        Ok(guard)
    }

    pub(crate) const fn start_time_ticks(&self) -> u64 {
        self.start_time_ticks
    }

    pub(crate) fn checkpoint(&self) -> Result<(), ProcessIdentityError> {
        let mut descriptors = [PollFd::new(&self.pidfd, PollFlags::IN)];
        let ready = poll(&mut descriptors, Some(&ZERO_TIMEOUT)).map_err(|source| {
            ProcessIdentityError::PollPidfd {
                source: std::io::Error::from_raw_os_error(source.raw_os_error()),
            }
        })?;
        if ready != 0 || !descriptors[0].revents().is_empty() {
            return Err(ProcessIdentityError::ProcessExited);
        }
        let observed = read_process_start_time(self.process_id)?;
        if observed != self.start_time_ticks {
            return Err(ProcessIdentityError::ProcessIdentityChanged);
        }
        Ok(())
    }
}

pub(crate) fn read_bounded_proc_file(
    path: &Path,
    kind: &'static str,
) -> Result<Vec<u8>, ProcessIdentityError> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|source| ProcessIdentityError::ReadProc { kind, source })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(ProcessIdentityError::InvalidProcFileType { kind });
    }
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|source| ProcessIdentityError::ReadProc { kind, source })?
        .take(MAX_PROC_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| ProcessIdentityError::ReadProc { kind, source })?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_PROC_FILE_BYTES {
        return Err(ProcessIdentityError::ProcFileTooLarge { kind });
    }
    Ok(bytes)
}

fn read_process_start_time(process_id: u32) -> Result<u64, ProcessIdentityError> {
    let path = PathBuf::from(format!("/proc/{process_id}/stat"));
    let bytes = read_bounded_proc_file(&path, "process stat")?;
    parse_process_start_time(&bytes)
}

fn parse_process_start_time(bytes: &[u8]) -> Result<u64, ProcessIdentityError> {
    let text = std::str::from_utf8(bytes).map_err(|_| ProcessIdentityError::InvalidProcessStat)?;
    let close = text
        .rfind(") ")
        .ok_or(ProcessIdentityError::InvalidProcessStat)?;
    let after_name = &text[close + 2..];
    let value = after_name
        .split_ascii_whitespace()
        .nth(19)
        .ok_or(ProcessIdentityError::InvalidProcessStat)?;
    if value.is_empty() || value.bytes().any(|byte| !byte.is_ascii_digit()) {
        return Err(ProcessIdentityError::InvalidProcessStat);
    }
    value
        .parse()
        .map_err(|_| ProcessIdentityError::InvalidProcessStat)
}

#[derive(Debug, Error)]
pub enum ProcessIdentityError {
    #[error("process ID must be a positive signed 32-bit value")]
    InvalidProcessId,
    #[error("cannot open a pidfd for the process: {source}")]
    OpenPidfd {
        #[source]
        source: std::io::Error,
    },
    #[error("cannot poll the process pidfd: {source}")]
    PollPidfd {
        #[source]
        source: std::io::Error,
    },
    #[error("the process exited while its kernel state was being inspected")]
    ProcessExited,
    #[error("the numeric PID referred to a different process during inspection")]
    ProcessIdentityChanged,
    #[error("cannot read {kind}: {source}")]
    ReadProc {
        kind: &'static str,
        #[source]
        source: std::io::Error,
    },
    #[error("{kind} is not a regular non-symlink proc file")]
    InvalidProcFileType { kind: &'static str },
    #[error("{kind} exceeds the bounded proc-file size")]
    ProcFileTooLarge { kind: &'static str },
    #[error("process stat does not contain a valid start-time field")]
    InvalidProcessStat,
}

#[cfg(test)]
mod tests {
    use super::{ProcessGuard, parse_process_start_time};

    #[test]
    fn stat_parser_handles_spaces_and_parentheses_in_process_name() {
        let mut fields = vec!["S".to_owned()];
        fields.extend((4..=21).map(|value| value.to_string()));
        fields.push("987654321".to_owned());
        fields.push("23".to_owned());
        let fixture = format!("42 (name with ) parens) {}\n", fields.join(" "));
        assert_eq!(
            parse_process_start_time(fixture.as_bytes()).expect("valid start time"),
            987_654_321
        );
        assert!(parse_process_start_time(b"42 malformed\n").is_err());
    }

    #[test]
    fn live_self_guard_is_stable() {
        let guard = ProcessGuard::open(std::process::id()).expect("open self pidfd");
        assert!(guard.start_time_ticks() > 0);
        guard.checkpoint().expect("self remains alive");
    }
}
