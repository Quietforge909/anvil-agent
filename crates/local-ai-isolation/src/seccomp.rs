use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SeccompProfile {
    InferenceOfflineV1,
    InferenceUnixSocketV1,
    ApplicationOfflineUnixV1,
    /// SDK IPC inside a controller-created, verified loopback-only namespace.
    ApplicationPrivateLoopbackV1 {
        outer_namespace_inode: u64,
    },
    CodingTestOfflineV1,
    CandidateVerifierOfflineV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SeccompStatus {
    pub profile: SeccompProfile,
    pub target_architecture: String,
    pub denied_syscall_count: usize,
}

#[cfg(target_os = "linux")]
pub(crate) use linux::apply;

#[cfg(target_os = "linux")]
#[path = "seccomp_linux.rs"]
mod linux;
