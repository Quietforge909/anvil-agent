use super::{SeccompProfile, SeccompStatus};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch, apply_filter,
};
use std::collections::BTreeMap;

pub(crate) fn apply(profile: SeccompProfile) -> Result<SeccompStatus, String> {
    let (program, denied_syscall_count) = compile(profile)?;
    apply_filter(&program).map_err(|error| error.to_string())?;
    Ok(SeccompStatus {
        profile,
        target_architecture: std::env::consts::ARCH.to_owned(),
        denied_syscall_count,
    })
}

fn compile(profile: SeccompProfile) -> Result<(BpfProgram, usize), String> {
    let rules = match profile {
        SeccompProfile::InferenceOfflineV1 => unconditional_rules(inference_offline_v1_syscalls()),
        SeccompProfile::InferenceUnixSocketV1 => inference_unix_socket_v1_rules()?,
        SeccompProfile::ApplicationOfflineUnixV1 => application_offline_unix_v1_rules()?,
        SeccompProfile::ApplicationPrivateLoopbackV1 { .. } => private_loopback_v1_rules()?,
        SeccompProfile::CodingTestOfflineV1 => {
            unconditional_rules(coding_test_offline_v1_syscalls())
        }
        SeccompProfile::CandidateVerifierOfflineV1 => candidate_verifier_offline_v1_rules()?,
    };
    let denied_syscall_count = rules.len();
    let architecture = TargetArch::try_from(std::env::consts::ARCH)
        .map_err(|error| format!("unsupported seccomp architecture: {error}"))?;
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM.cast_unsigned()),
        architecture,
    )
    .map_err(|error| error.to_string())?;
    let program = filter
        .try_into()
        .map_err(|error: seccompiler::BackendError| error.to_string())?;
    Ok((program, denied_syscall_count))
}

fn unconditional_rules(syscalls: Vec<i64>) -> BTreeMap<i64, Vec<SeccompRule>> {
    syscalls
        .into_iter()
        .map(|syscall| (syscall, Vec::new()))
        .collect()
}

fn inference_unix_socket_v1_rules() -> Result<BTreeMap<i64, Vec<SeccompRule>>, String> {
    let denied = inference_offline_non_network_syscalls()
        .into_iter()
        .chain([libc::SYS_connect, libc::SYS_socketpair])
        .collect::<Vec<_>>();
    let expected_unconditional_count = denied.len();
    let mut rules = unconditional_rules(denied);
    if rules.len() != expected_unconditional_count {
        return Err("seccomp profile contains duplicate syscall numbers".to_owned());
    }
    let non_unix_domain = SeccompCondition::new(
        0,
        SeccompCmpArgLen::Dword,
        SeccompCmpOp::Ne,
        u64::try_from(libc::AF_UNIX).map_err(|error| error.to_string())?,
    )
    .map_err(|error| error.to_string())?;
    let non_unix_socket =
        SeccompRule::new(vec![non_unix_domain]).map_err(|error| error.to_string())?;
    if rules
        .insert(libc::SYS_socket, vec![non_unix_socket])
        .is_some()
    {
        return Err("seccomp profile contains duplicate socket rules".to_owned());
    }
    Ok(rules)
}

fn application_offline_unix_v1_rules() -> Result<BTreeMap<i64, Vec<SeccompRule>>, String> {
    let denied = inference_offline_non_network_syscalls();
    let expected_unconditional_count = denied.len();
    let mut rules = unconditional_rules(denied);
    if rules.len() != expected_unconditional_count {
        return Err("seccomp profile contains duplicate syscall numbers".to_owned());
    }
    for syscall in [libc::SYS_socket, libc::SYS_socketpair] {
        let non_unix_domain = SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Ne,
            u64::try_from(libc::AF_UNIX).map_err(|error| error.to_string())?,
        )
        .map_err(|error| error.to_string())?;
        let non_unix_rule =
            SeccompRule::new(vec![non_unix_domain]).map_err(|error| error.to_string())?;
        if rules.insert(syscall, vec![non_unix_rule]).is_some() {
            return Err("seccomp profile contains duplicate socket rules".to_owned());
        }
    }
    Ok(rules)
}

fn private_loopback_v1_rules() -> Result<BTreeMap<i64, Vec<SeccompRule>>, String> {
    let mut rules = application_offline_unix_v1_rules()?;
    let condition = |argument, value| {
        SeccompCondition::new(argument, SeccompCmpArgLen::Dword, SeccompCmpOp::Ne, value)
            .map_err(|error| error.to_string())
    };
    // UNIX IPC remains available; the SDK's IPv4 transport is stream-only.
    let other_domain = SeccompRule::new(vec![
        condition(0, libc::AF_UNIX as u64)?,
        condition(0, libc::AF_INET as u64)?,
        condition(0, libc::AF_NETLINK as u64)?,
    ])
    .map_err(|error| error.to_string())?;
    let mut other_type = vec![
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Eq,
            libc::AF_INET as u64,
        )
        .map_err(|error| error.to_string())?,
    ];
    for flags in [
        0,
        libc::SOCK_CLOEXEC,
        libc::SOCK_NONBLOCK,
        libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
    ] {
        other_type.push(condition(1, (libc::SOCK_STREAM | flags) as u64)?);
    }
    // glibc getifaddrs (used by PyTorch/Gloo) queries NETLINK_ROUTE.
    // This profile is admitted only inside a verified loopback-only namespace;
    // retain the other Netlink protocol and socket-type restrictions.
    let netlink_domain = || {
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Eq,
            libc::AF_NETLINK as u64,
        )
        .map_err(|error| error.to_string())
    };
    let other_netlink_protocol = SeccompRule::new(vec![
        netlink_domain()?,
        condition(2, libc::NETLINK_ROUTE as u64)?,
    ])
    .map_err(|error| error.to_string())?;
    let mut other_netlink_type = vec![netlink_domain()?];
    for flags in [
        0,
        libc::SOCK_CLOEXEC,
        libc::SOCK_NONBLOCK,
        libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
    ] {
        other_netlink_type.push(condition(1, (libc::SOCK_RAW | flags) as u64)?);
    }
    rules.insert(
        libc::SYS_socket,
        vec![
            other_domain,
            SeccompRule::new(other_type).map_err(|error| error.to_string())?,
            other_netlink_protocol,
            SeccompRule::new(other_netlink_type).map_err(|error| error.to_string())?,
        ],
    );
    Ok(rules)
}

fn inference_offline_v1_syscalls() -> Vec<i64> {
    let mut syscalls = vec![
        // No runtime networking, including use of accidentally inherited sockets.
        libc::SYS_accept,
        libc::SYS_accept4,
        libc::SYS_bind,
        libc::SYS_connect,
        libc::SYS_listen,
        libc::SYS_recvfrom,
        libc::SYS_recvmmsg,
        libc::SYS_recvmsg,
        libc::SYS_sendmmsg,
        libc::SYS_sendmsg,
        libc::SYS_sendto,
        libc::SYS_setsockopt,
        libc::SYS_shutdown,
        libc::SYS_socket,
        libc::SYS_socketpair,
    ];
    syscalls.extend(inference_offline_non_network_syscalls());
    syscalls
}

fn inference_offline_non_network_syscalls() -> Vec<i64> {
    vec![
        // No namespace, mount, kernel, module, keyring, or tracing control.
        libc::SYS_add_key,
        libc::SYS_bpf,
        libc::SYS_delete_module,
        libc::SYS_finit_module,
        libc::SYS_init_module,
        libc::SYS_kexec_file_load,
        libc::SYS_kexec_load,
        libc::SYS_keyctl,
        libc::SYS_mount,
        libc::SYS_mount_setattr,
        libc::SYS_move_mount,
        libc::SYS_open_by_handle_at,
        libc::SYS_open_tree,
        libc::SYS_perf_event_open,
        libc::SYS_pidfd_getfd,
        libc::SYS_pivot_root,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_ptrace,
        libc::SYS_reboot,
        libc::SYS_request_key,
        libc::SYS_setns,
        libc::SYS_swapoff,
        libc::SYS_swapon,
        libc::SYS_umount2,
        libc::SYS_unshare,
        libc::SYS_userfaultfd,
    ]
}

fn coding_test_offline_v1_syscalls() -> Vec<i64> {
    let mut syscalls = inference_offline_v1_syscalls();
    syscalls.extend([
        // A candidate test binary cannot create descendants, escape its
        // process group, or signal peer processes. `execve` remains available
        // because the sandbox helper must cross one exec boundary after the
        // filter is installed; no descendant can be created first.
        libc::SYS_clone,
        libc::SYS_clone3,
        libc::SYS_fork,
        libc::SYS_kill,
        libc::SYS_pidfd_open,
        libc::SYS_pidfd_send_signal,
        libc::SYS_setpgid,
        libc::SYS_setsid,
        libc::SYS_tgkill,
        libc::SYS_tkill,
        libc::SYS_vfork,
    ]);
    syscalls
}

fn candidate_verifier_offline_v1_syscalls() -> Vec<i64> {
    let mut syscalls = coding_test_offline_v1_syscalls();
    // Landlock ABI 4 does not mediate these metadata operations. A verifier
    // candidate must also be unable to change a peer process's resource limits
    // or bypass the syscall policy through asynchronous I/O.
    syscalls.extend([
        libc::SYS_chmod,
        libc::SYS_fchmod,
        libc::SYS_fchmodat,
        libc::SYS_fchmodat2,
        libc::SYS_chown,
        libc::SYS_fchown,
        libc::SYS_fchownat,
        libc::SYS_lchown,
        libc::SYS_utime,
        libc::SYS_utimes,
        libc::SYS_futimesat,
        libc::SYS_utimensat,
        libc::SYS_setxattr,
        libc::SYS_lsetxattr,
        libc::SYS_fsetxattr,
        libc::SYS_removexattr,
        libc::SYS_lremovexattr,
        libc::SYS_fremovexattr,
        libc::SYS_prlimit64,
        libc::SYS_setpriority,
        libc::SYS_sched_setaffinity,
        libc::SYS_sched_setparam,
        libc::SYS_sched_setscheduler,
        libc::SYS_sched_setattr,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_rt_sigqueueinfo,
        libc::SYS_rt_tgsigqueueinfo,
        libc::SYS_ioctl,
        libc::SYS_msgget,
        libc::SYS_msgctl,
        libc::SYS_msgsnd,
        libc::SYS_msgrcv,
        libc::SYS_semget,
        libc::SYS_semctl,
        libc::SYS_semop,
        libc::SYS_semtimedop,
        libc::SYS_shmget,
        libc::SYS_shmctl,
        libc::SYS_shmat,
        libc::SYS_shmdt,
    ]);
    syscalls
}

fn candidate_verifier_offline_v1_rules() -> Result<BTreeMap<i64, Vec<SeccompRule>>, String> {
    // Linux UAPI asm-generic/fcntl.h; libc does not expose this constant here.
    const F_SETOWN_EX: i32 = 15;
    let mut rules = unconditional_rules(candidate_verifier_offline_v1_syscalls());
    let mut signal_controls = Vec::new();
    for operation in [
        libc::F_SETOWN,
        F_SETOWN_EX,
        libc::F_NOTIFY,
        libc::F_SETLEASE,
    ] {
        let condition = SeccompCondition::new(
            1,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Eq,
            u64::try_from(operation).map_err(|error| error.to_string())?,
        )
        .map_err(|error| error.to_string())?;
        signal_controls.push(SeccompRule::new(vec![condition]).map_err(|error| error.to_string())?);
    }
    rules.insert(libc::SYS_fcntl, signal_controls);
    Ok(rules)
}

#[cfg(test)]
mod tests {
    use super::{
        SeccompProfile, application_offline_unix_v1_rules, candidate_verifier_offline_v1_syscalls,
        coding_test_offline_v1_syscalls, compile, inference_offline_v1_syscalls,
        inference_unix_socket_v1_rules,
    };
    use std::collections::BTreeSet;

    #[test]
    fn inference_profile_is_duplicate_free_and_compiles() {
        let denied = inference_offline_v1_syscalls();
        assert_eq!(denied.len(), denied.iter().collect::<BTreeSet<_>>().len());
        assert!(denied.contains(&libc::SYS_socket));
        assert!(denied.contains(&libc::SYS_unshare));
        assert!(!denied.contains(&libc::SYS_io_uring_setup));
        assert!(!denied.contains(&libc::SYS_clone3));
        let (program, count) =
            compile(SeccompProfile::InferenceOfflineV1).expect("compile fixed inference profile");
        assert_eq!(count, denied.len());
        assert!(!program.is_empty());
    }

    #[test]
    fn unix_socket_profile_conditionally_denies_socket_domains() {
        let rules = inference_unix_socket_v1_rules().expect("compile Unix socket rules");
        assert_eq!(rules[&libc::SYS_socket].len(), 1);
        assert!(rules.contains_key(&libc::SYS_connect));
        assert!(rules.contains_key(&libc::SYS_socketpair));
        assert!(!rules.contains_key(&libc::SYS_accept));
        assert!(!rules.contains_key(&libc::SYS_bind));
        let (program, count) = compile(SeccompProfile::InferenceUnixSocketV1)
            .expect("compile Unix socket inference profile");
        assert_eq!(count, rules.len());
        assert!(!program.is_empty());
    }

    #[test]
    fn application_profile_allows_unix_clients_but_denies_ip_socket_domains() {
        let rules = application_offline_unix_v1_rules().expect("compile application rules");
        assert_eq!(rules[&libc::SYS_socket].len(), 1);
        assert_eq!(rules[&libc::SYS_socketpair].len(), 1);
        assert!(!rules.contains_key(&libc::SYS_connect));
        assert!(!rules.contains_key(&libc::SYS_accept));
        assert!(!rules.contains_key(&libc::SYS_bind));
        let (program, count) = compile(SeccompProfile::ApplicationOfflineUnixV1)
            .expect("compile offline application profile");
        assert_eq!(count, rules.len());
        assert!(!program.is_empty());
    }

    #[test]
    fn profile_json_name_is_stable() {
        let encoded =
            serde_json::to_string(&SeccompProfile::InferenceOfflineV1).expect("serialize profile");
        assert_eq!(encoded, "\"inference_offline_v1\"");
        assert_eq!(
            serde_json::from_str::<SeccompProfile>(&encoded).expect("parse profile"),
            SeccompProfile::InferenceOfflineV1
        );
        let unix = serde_json::to_string(&SeccompProfile::InferenceUnixSocketV1)
            .expect("serialize Unix socket profile");
        assert_eq!(unix, "\"inference_unix_socket_v1\"");
        assert_eq!(
            serde_json::from_str::<SeccompProfile>(&unix).expect("parse Unix socket profile"),
            SeccompProfile::InferenceUnixSocketV1
        );
        let application = serde_json::to_string(&SeccompProfile::ApplicationOfflineUnixV1)
            .expect("serialize application profile");
        assert_eq!(application, "\"application_offline_unix_v1\"");
        assert_eq!(
            serde_json::from_str::<SeccompProfile>(&application)
                .expect("parse application profile"),
            SeccompProfile::ApplicationOfflineUnixV1
        );
        let coding = serde_json::to_string(&SeccompProfile::CodingTestOfflineV1)
            .expect("serialize coding-test profile");
        assert_eq!(coding, "\"coding_test_offline_v1\"");
        assert_eq!(
            serde_json::from_str::<SeccompProfile>(&coding).expect("parse coding-test profile"),
            SeccompProfile::CodingTestOfflineV1
        );
    }

    #[test]
    fn coding_test_profile_denies_process_creation_group_escape_and_signals() {
        let denied = coding_test_offline_v1_syscalls();
        assert_eq!(denied.len(), denied.iter().collect::<BTreeSet<_>>().len());
        for syscall in [
            libc::SYS_socket,
            libc::SYS_clone,
            libc::SYS_clone3,
            libc::SYS_fork,
            libc::SYS_kill,
            libc::SYS_setpgid,
            libc::SYS_setsid,
            libc::SYS_vfork,
        ] {
            assert!(denied.contains(&syscall));
        }
        assert!(!denied.contains(&libc::SYS_execve));
        let (program, count) =
            compile(SeccompProfile::CodingTestOfflineV1).expect("compile coding-test profile");
        assert_eq!(count, denied.len());
        assert!(!program.is_empty());
    }

    #[test]
    fn verifier_profile_closes_metadata_and_peer_resource_mutation_paths() {
        let denied = candidate_verifier_offline_v1_syscalls();
        assert_eq!(denied.len(), denied.iter().collect::<BTreeSet<_>>().len());
        for syscall in [
            libc::SYS_chmod,
            libc::SYS_utimensat,
            libc::SYS_prlimit64,
            libc::SYS_setxattr,
            libc::SYS_io_uring_setup,
        ] {
            assert!(denied.contains(&syscall));
        }
        let (program, count) = compile(SeccompProfile::CandidateVerifierOfflineV1)
            .expect("compile candidate verifier profile");
        assert_eq!(count, denied.len() + 1);
        assert!(!program.is_empty());
    }
}
