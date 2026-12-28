//! Small, fail-closed process-isolation helpers.

#[cfg(any(target_os = "linux", windows))]
mod bounded_command;
#[cfg(target_os = "linux")]
mod cgroup_scope;
#[cfg(target_os = "linux")]
mod kernel_namespace;
#[cfg(target_os = "linux")]
mod landlock_exec;
#[cfg(target_os = "linux")]
mod mount_namespace;
#[cfg(target_os = "linux")]
mod network_namespace;
#[cfg(target_os = "linux")]
mod observed_command;
#[cfg(target_os = "linux")]
mod oci;
#[cfg(target_os = "linux")]
mod oci_inspect;
#[cfg(target_os = "linux")]
mod oci_kernel;
#[cfg(target_os = "linux")]
mod process_execution;
#[cfg(target_os = "linux")]
mod process_identity;
#[cfg(any(target_os="linux",windows))]
mod pty_command;
#[cfg(target_os = "linux")]
mod sealed_aegis_rule;
#[cfg(target_os = "linux")]
mod sealed_c_frame;
mod seccomp;

#[cfg(any(target_os = "linux", windows))]
pub use bounded_command::{
    BoundedChild, BoundedCommandError, BoundedCommandReceipt, BoundedCommandSpec,
    BoundedCommandTermination, BoundedStreamReceipt,
};
#[cfg(target_os = "linux")]
pub use cgroup_scope::{
    CGROUP_SCOPE_POLICY_VERSION, CgroupScopeError, CgroupScopePolicy, EffectiveCgroupReceipt,
    EffectiveCgroupRequest, ScopedCommand, enable_memory_oom_group, systemd_scope_command,
    systemd_scope_command_with_runtime_max, verify_effective_cgroup, verify_process_cgroup,
};
#[cfg(target_os = "linux")]
pub use kernel_namespace::{
    IdMapEntry, KERNEL_NAMESPACE_POLICY_VERSION, KERNEL_NAMESPACE_RECEIPT_VERSION,
    KernelNamespaceError, KernelNamespacePolicy, KernelNamespaceReceipt, NamespaceComparison,
    NamespaceIdentity, verify_process_namespaces,
};
#[cfg(target_os = "linux")]
pub use landlock_exec::{
    Enforcement, EnvironmentVariable, IsolationStatus, LandlockAbi, PrivateLoopbackStatus, SandboxError, SandboxPolicy,
    apply_policy, execute, load_policy, parse_policy,
};
#[cfg(target_os = "linux")]
pub use mount_namespace::{
    EFFECTIVE_MOUNT_POLICY_VERSION, EFFECTIVE_MOUNT_RECEIPT_VERSION, EffectiveBindMount,
    EffectiveMountPolicy, EffectiveMountReceipt, EffectiveTmpfsMount, FilesystemIdentity,
    MountNamespaceError, verify_process_mounts,
};
#[cfg(target_os = "linux")]
pub use network_namespace::{
    NETWORK_NAMESPACE_RECEIPT_VERSION, NetworkNamespaceError, NetworkNamespaceReceipt,
    verify_network_namespace,
};
#[cfg(target_os = "linux")]
pub use observed_command::{ObservedCommandReceipt, observe_isolated_command};
#[cfg(target_os = "linux")]
pub use oci::{
    OCI_INFERENCE_POLICY_VERSION, OciBindMount, OciCommand, OciError, OciInferencePolicy,
    OciTmpfsMount, parse_oci_inference_policy, podman_inference_command,
};
#[cfg(target_os = "linux")]
pub use oci_inspect::{
    OCI_INSPECT_RECEIPT_VERSION, OciInspectError, OciInspectMount, OciInspectReceipt,
    validate_podman_inspect_json, verify_podman_inspect,
};
#[cfg(target_os = "linux")]
pub use oci_kernel::{
    AttestationStatus, OCI_KERNEL_RECEIPT_VERSION, OciKernelError, OciKernelReceipt,
    verify_oci_kernel_state,
};
#[cfg(target_os = "linux")]
pub use process_execution::{
    PROCESS_EXECUTION_RECEIPT_VERSION, ProcessExecutionError, ProcessExecutionReceipt,
    verify_process_execution,
};
#[cfg(target_os = "linux")]
pub use process_identity::ProcessIdentityError;
#[cfg(any(target_os="linux",windows))]
pub use pty_command::{
    BoundedPtyChild, BoundedPtyError, BoundedPtyReceipt, BoundedPtySnapshot, BoundedPtySpec,
    BoundedPtyTermination,
};
#[cfg(target_os = "linux")]
pub use sealed_aegis_rule::{
    AegisRuleSourceMetrics, SEALED_AEGIS_RULE_EXPECTED_FINAL, SEALED_RESUME_GRAPH_EXPECTED_FINAL,
    SEALED_ROUTE_LEDGER_EXPECTED_FINAL, SEALED_WINDOW_FORGE_EXPECTED_FINAL,
    SealedAegisRuleAttemptReceipt, SealedAegisRuleError, SealedAegisRuleFileReceipt,
    SealedAegisRulePhaseReceipt, SealedAegisRuleVerifier, SealedAegisRuleVerifierConfig,
    sealed_aegis_rule_environment, sealed_aegis_rule_environment_from_source,
    sealed_aegis_rule_resume_scenario_v1, sealed_aegis_rule_scenario_v2,
    sealed_aegis_rule_unattended_scenario_v1, sealed_resume_graph_environment,
    sealed_resume_graph_environment_from_source, sealed_resume_graph_unattended_scenario_v1,
    sealed_route_ledger_environment, sealed_route_ledger_environment_from_source,
    sealed_route_ledger_unattended_scenario_v1, sealed_window_forge_environment,
    sealed_window_forge_environment_from_source, sealed_window_forge_unattended_scenario_v1,
};
#[cfg(target_os = "linux")]
pub use sealed_c_frame::{
    SEALED_C_FRAME_EXPECTED_FINAL, SealedCFrameAttemptReceipt, SealedCFrameError,
    SealedCFrameFileReceipt, SealedCFramePhaseReceipt, SealedCFrameVerifier,
    SealedCFrameVerifierConfig, sealed_c_frame_environment, sealed_c_frame_scenario_v1,
};
pub use seccomp::{SeccompProfile, SeccompStatus};
