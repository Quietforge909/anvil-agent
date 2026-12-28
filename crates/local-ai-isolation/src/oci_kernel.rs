use crate::{
    CGROUP_SCOPE_POLICY_VERSION, EFFECTIVE_MOUNT_POLICY_VERSION, EffectiveCgroupReceipt,
    EffectiveCgroupRequest, EffectiveMountPolicy, EffectiveMountReceipt,
    KERNEL_NAMESPACE_POLICY_VERSION, KernelNamespaceError, KernelNamespacePolicy,
    KernelNamespaceReceipt, MountNamespaceError, NetworkNamespaceError, NetworkNamespaceReceipt,
    OciInferencePolicy, OciInspectReceipt, ProcessExecutionError, ProcessExecutionReceipt,
    SandboxPolicy, verify_effective_cgroup, verify_network_namespace, verify_process_execution,
    verify_process_mounts, verify_process_namespaces,
};
use serde::Serialize;
use thiserror::Error;

pub const OCI_KERNEL_RECEIPT_VERSION: u32 = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestationStatus {
    Verified,
    Required,
    NotApplicable,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OciKernelReceipt {
    pub version: u32,
    pub container_id: String,
    pub container_name: String,
    pub process_id: u32,
    pub process_start_time_ticks: u64,
    pub inspect: OciInspectReceipt,
    pub namespaces: KernelNamespaceReceipt,
    pub network: NetworkNamespaceReceipt,
    pub mounts: EffectiveMountReceipt,
    pub execution: ProcessExecutionReceipt,
    pub cgroup: EffectiveCgroupReceipt,
    pub kernel_namespaces: AttestationStatus,
    pub effective_cgroup: AttestationStatus,
    pub effective_process_sandbox: AttestationStatus,
    pub network_egress: AttestationStatus,
    pub effective_mounts: AttestationStatus,
    pub cdi_devices: AttestationStatus,
}

/// Reinspect the live process named by an admitted Podman inspect receipt and
/// compose effective kernel namespace, process-sandbox, and cgroup evidence.
///
/// The network receipt additionally requires exact loopback-only interfaces,
/// no IPv4 or non-loopback IPv6 routes, and empty Internet/packet socket tables.
/// The mount receipt requires a read-only private root, exact source
/// device/inode identities and flags, bounded tmpfs capacity, and no nested
/// mount shadowing below admitted destinations.
/// The execution receipt verifies the final program inode, argument vector,
/// initial environment, and working directory requested by the inner sandbox
/// policy rather than trusting the container entrypoint request.
/// CDI device visibility remains separate: a requested CDI device is not proof
/// of the effective device/cgroup/ioctl surface.
///
/// # Errors
///
/// Returns [`OciKernelError`] if the inspect receipt and policy disagree, or if
/// either live kernel verifier fails. Receipts for two different process
/// lifetimes cannot be composed even when the numeric PID is identical.
pub fn verify_oci_kernel_state(
    inspect: &OciInspectReceipt,
    policy: &OciInferencePolicy,
    sandbox_policy: &SandboxPolicy,
) -> Result<OciKernelReceipt, OciKernelError> {
    verify_linkage(inspect, policy)?;
    let namespace_policy = KernelNamespacePolicy {
        version: KERNEL_NAMESPACE_POLICY_VERSION,
        run_as_uid: policy.run_as_uid,
        run_as_gid: policy.run_as_gid,
        keep_supplementary_groups: policy.keep_supplementary_groups,
        require_container_init: true,
        expected_apparmor_profile: Some(policy.apparmor_profile.clone()),
    };
    let namespaces = verify_process_namespaces(&namespace_policy, inspect.process_id)?;
    let network =
        verify_network_namespace(inspect.process_id, namespaces.process_start_time_ticks)?;
    let mounts = verify_process_mounts(
        &EffectiveMountPolicy {
            version: EFFECTIVE_MOUNT_POLICY_VERSION,
            require_read_only_root: true,
            mounts: policy.mounts.clone(),
            tmpfs: policy.tmpfs.clone(),
        },
        inspect.process_id,
        namespaces.process_start_time_ticks,
    )?;
    let execution = verify_process_execution(
        sandbox_policy,
        inspect.process_id,
        namespaces.process_start_time_ticks,
    )?;
    let cgroup_request = EffectiveCgroupRequest {
        version: CGROUP_SCOPE_POLICY_VERSION,
        cgroup_path: inspect.cgroup_path.clone(),
        memory_high_bytes: inspect.memory_high_bytes,
        memory_max_bytes: inspect.memory_max_bytes,
        memory_swap_max_bytes: inspect.memory_swap_max_bytes,
        tasks_max: inspect.tasks_max,
        cpu_weight: None,
    };
    let cgroup = verify_effective_cgroup(&cgroup_request, inspect.process_id)?;
    if namespaces.process_start_time_ticks != cgroup.process_start_time_ticks
        || namespaces.process_start_time_ticks != network.process_start_time_ticks
        || namespaces.process_start_time_ticks != mounts.process_start_time_ticks
        || namespaces.process_start_time_ticks != execution.process_start_time_ticks
    {
        return Err(OciKernelError::ProcessLifetimeMismatch);
    }

    Ok(OciKernelReceipt {
        version: OCI_KERNEL_RECEIPT_VERSION,
        container_id: inspect.container_id.clone(),
        container_name: inspect.container_name.clone(),
        process_id: inspect.process_id,
        process_start_time_ticks: namespaces.process_start_time_ticks,
        inspect: inspect.clone(),
        namespaces,
        network,
        mounts,
        execution,
        cgroup,
        kernel_namespaces: AttestationStatus::Verified,
        effective_cgroup: AttestationStatus::Verified,
        effective_process_sandbox: AttestationStatus::Verified,
        network_egress: AttestationStatus::Verified,
        effective_mounts: AttestationStatus::Verified,
        cdi_devices: if inspect.requires_cdi_device_receipt {
            AttestationStatus::Required
        } else {
            AttestationStatus::NotApplicable
        },
    })
}

fn verify_linkage(
    inspect: &OciInspectReceipt,
    policy: &OciInferencePolicy,
) -> Result<(), OciKernelError> {
    let cdi_receipt_required = !policy.cdi_devices.is_empty();
    if !inspect.requires_kernel_namespace_receipt
        || !inspect.requires_effective_cgroup_receipt
        || inspect.process_id == 0
        || inspect.container_name != policy.container_name
        || inspect.image_name != policy.image_reference
        || inspect.apparmor_profile != policy.apparmor_profile
        || inspect.network_mode != "none"
        || inspect.memory_high_bytes != policy.memory_high_bytes
        || inspect.memory_max_bytes != policy.memory_max_bytes
        || inspect.memory_swap_max_bytes != policy.memory_swap_max_bytes
        || inspect.tasks_max != policy.tasks_max
        || inspect.requested_cdi_devices != policy.cdi_devices
        || inspect.requires_cdi_device_receipt != cdi_receipt_required
    {
        return Err(OciKernelError::InspectPolicyMismatch);
    }
    Ok(())
}

#[derive(Debug, Error)]
pub enum OciKernelError {
    #[error("OCI inspect receipt does not match the admitted inference policy")]
    InspectPolicyMismatch,
    #[error(transparent)]
    KernelNamespace(#[from] KernelNamespaceError),
    #[error(transparent)]
    Cgroup(#[from] crate::CgroupScopeError),
    #[error(transparent)]
    NetworkNamespace(#[from] NetworkNamespaceError),
    #[error(transparent)]
    MountNamespace(#[from] MountNamespaceError),
    #[error(transparent)]
    ProcessExecution(#[from] ProcessExecutionError),
    #[error("kernel receipts describe different process lifetimes")]
    ProcessLifetimeMismatch,
}
