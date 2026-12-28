use super::{PinnedExecutable, PinnedRuntimeTree, verify_pinned_executable, verify_runtime_tree};
use local_ai_core::Sha256Digest;
use local_ai_isolation::{
    BoundedChild, BoundedCommandSpec, CGROUP_SCOPE_POLICY_VERSION, CgroupScopePolicy,
    enable_memory_oom_group, systemd_scope_command_with_runtime_max, verify_process_cgroup,
};
use local_ai_research::{
    AdapterFailure, YoutubeMetadata, YoutubeProvider, YoutubeSearchResult,
    valid_youtube_video_id, validate_youtube_query,
};
use local_ai_store::EvidenceStore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use super::super::youtube_protocol::{READY, failure, digest, parse_search, parse_metadata};
static NEXT: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxYoutubeProfile {
    pub version: u16,
    pub python: PinnedExecutable,
    pub python_entry: PathBuf,
    pub adapter: PinnedExecutable,
    pub runtime_tree: PinnedRuntimeTree,
    pub bubblewrap: PinnedExecutable,
    pub systemd_run: PinnedExecutable,
    pub control_environment: BTreeMap<String, String>,
    pub scratch_root: PathBuf,
    pub timeout_ms: u64,
    pub maximum_metadata_bytes: usize,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxYoutubeRuntimeReceipt {
    pub version: u16,
    pub profile: LinuxYoutubeProfile,
    pub configuration_sha256: Sha256Digest,
    pub isolation_profile_sha256: Sha256Digest,
    pub integrity_sha256: Sha256Digest,
}




pub struct LinuxYoutubeAdapter<'a> {
    profile: LinuxYoutubeProfile,
    evidence: &'a EvidenceStore,
    receipt: LinuxYoutubeRuntimeReceipt,
}

impl LinuxYoutubeRuntimeReceipt {
    pub fn verify(&self) -> Result<(), AdapterFailure> {
        let zero = Sha256Digest::from_bytes([0; 32]);
        let mut unsigned = self.clone();
        unsigned.integrity_sha256 = zero;
        if self.version != 1
            || self.configuration_sha256 != digest(&self.profile)?
            || self.isolation_profile_sha256 != isolation_digest(&self.profile)?
            || self.integrity_sha256 != digest(&unsigned)?
        {
            return Err(failure("YouTube runtime receipt identity changed"));
        }
        validate_profile(&self.profile)
    }
}

fn isolation_digest(profile: &LinuxYoutubeProfile) -> Result<Sha256Digest, AdapterFailure> {
    digest(
        &json!({"version":1,"bubblewrap":profile.bubblewrap,"systemd_run":profile.systemd_run,
        "runtime_tree":profile.runtime_tree,"scratch_root":profile.scratch_root,
        "timeout_ms":profile.timeout_ms,"metadata_bytes":profile.maximum_metadata_bytes,
        "network":"host shared; fixed public YouTube metadata endpoints; captions use bounded public reader",
        "files":"read-only runtime and resolver/certificates; private HOME; no owner home or D-Bus mount",
        "memory_high":384*1024*1024u64,"memory_max":512*1024*1024u64,"swap_max":0,"tasks_max":32,
        "plugins":false,"remote_components":false,"js_runtimes":false,"media_download":false}),
    )
}

fn validate_profile(profile: &LinuxYoutubeProfile) -> Result<(), AdapterFailure> {
    if profile.version != 1
        || !(1000..=60000).contains(&profile.timeout_ms)
        || !(1024..=32 * 1024 * 1024).contains(&profile.maximum_metadata_bytes)
        || !profile.scratch_root.is_absolute()
        || !profile.scratch_root.is_dir()
        || profile.scratch_root.canonicalize().map_err(failure)? != profile.scratch_root
        || !profile.python_entry.starts_with(&profile.runtime_tree.root)
        || profile.python_entry.canonicalize().map_err(failure)? != profile.python.path
        || profile.python_entry != profile.python.path
        || profile.control_environment.len() != 2
        || !["DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"]
            .iter()
            .all(|key| {
                profile
                    .control_environment
                    .get(*key)
                    .is_some_and(|value| !value.is_empty() && value.len() <= 4096)
            })
    {
        return Err(failure("invalid bounded YouTube runtime profile"));
    }
    for binary in [
        &profile.python,
        &profile.adapter,
        &profile.bubblewrap,
        &profile.systemd_run,
    ] {
        if !binary.path.is_absolute() || binary.path.canonicalize().map_err(failure)? != binary.path
        {
            return Err(failure("YouTube executable path must be canonical"));
        }
        verify_pinned_executable(binary).map_err(failure)?;
    }
    verify_runtime_tree(&profile.runtime_tree).map_err(failure)
}

impl<'a> LinuxYoutubeAdapter<'a> {
    pub fn new(
        profile: LinuxYoutubeProfile,
        evidence: &'a EvidenceStore,
    ) -> Result<Self, AdapterFailure> {
        validate_profile(&profile)?;
        let mut receipt = LinuxYoutubeRuntimeReceipt {
            version: 1,
            configuration_sha256: digest(&profile)?,
            isolation_profile_sha256: isolation_digest(&profile)?,
            profile: profile.clone(),
            integrity_sha256: Sha256Digest::from_bytes([0; 32]),
        };
        receipt.integrity_sha256 = digest(&receipt)?;
        Ok(Self {
            profile,
            evidence,
            receipt,
        })
    }
    #[must_use]
    pub fn runtime_receipt(&self) -> &LinuxYoutubeRuntimeReceipt {
        &self.receipt
    }

    fn sandbox_arguments(&self, mode: &str, subject: &str, limit: u16) -> Vec<OsString> {
        let mut args: Vec<OsString> = [
            "--unshare-all",
            "--share-net",
            "--die-with-parent",
            "--new-session",
            "--cap-drop",
            "ALL",
            "--clearenv",
        ]
        .into_iter()
        .map(Into::into)
        .collect();
        for path in [
            PathBuf::from("/usr"),
            PathBuf::from("/lib"),
            PathBuf::from("/lib64"),
            PathBuf::from("/etc/ssl/certs"),
            PathBuf::from("/etc/resolv.conf"),
            PathBuf::from("/etc/nsswitch.conf"),
            PathBuf::from("/etc/hosts"),
            PathBuf::from("/etc/ld.so.cache"),
            self.profile.runtime_tree.root.clone(),
            self.profile.adapter.path.clone(),
        ] {
            if path.exists() {
                args.extend([
                    "--ro-bind".into(),
                    path.clone().into_os_string(),
                    path.into_os_string(),
                ]);
            }
        }
        args.extend(
            [
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--tmpfs",
                "/tmp",
                "--dir",
                "/private",
                "--chdir",
                "/private",
                "--setenv",
                "HOME",
                "/private",
                "--setenv",
                "LANG",
                "C.UTF-8",
                "--setenv",
                "PATH",
                "/usr/bin:/bin",
            ]
            .into_iter()
            .map(OsString::from),
        );
        args.push(self.profile.python_entry.clone().into_os_string());
        args.extend([
            "-I".into(),
            "-B".into(),
            "-u".into(),
            self.profile.adapter.path.clone().into_os_string(),
            mode.into(),
            subject.into(),
            limit.to_string().into(),
        ]);
        args
    }

    fn run(
        &self,
        mode: &str,
        subject: &str,
        limit: u16,
    ) -> Result<(Value, Sha256Digest), AdapterFailure> {
        self.receipt.verify()?;
        let temp = tempfile::Builder::new()
            .prefix("youtube-")
            .tempdir_in(&self.profile.scratch_root)
            .map_err(failure)?;
        let args = self.sandbox_arguments(mode, subject, limit);
        let unit = format!(
            "local-ai-youtube-{}-{}.scope",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let policy = CgroupScopePolicy {
            version: CGROUP_SCOPE_POLICY_VERSION,
            unit_name: unit.clone(),
            memory_high_bytes: 384 * 1024 * 1024,
            memory_max_bytes: 512 * 1024 * 1024,
            memory_swap_max_bytes: 0,
            tasks_max: 32,
            cpu_weight: None,
        };
        let scoped = systemd_scope_command_with_runtime_max(
            &self.profile.systemd_run.path,
            &policy,
            self.profile.timeout_ms.div_ceil(1000) + 2,
            &self.profile.bubblewrap.path,
            &args,
        )
        .map_err(failure)?;
        let spec = BoundedCommandSpec {
            program: scoped.program,
            arguments: scoped.arguments,
            environment: self
                .profile
                .control_environment
                .iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
            current_directory: temp.path().to_owned(),
            timeout: Duration::from_millis(self.profile.timeout_ms),
            terminate_grace: Duration::from_secs(1),
            readiness_timeout: Duration::from_secs(5),
            readiness_prefix: Some(READY.to_vec()),
            max_stdout_bytes: self.profile.maximum_metadata_bytes,
            max_stderr_bytes: 8192,
        };
        let mut child = BoundedChild::spawn(&spec).map_err(failure)?;
        let preparation = (|| {
            child.wait_for_readiness().map_err(failure)?;
            let first = verify_process_cgroup(&policy, child.process_id()).map_err(failure)?;
            let cgroup = enable_memory_oom_group(&policy, child.process_id()).map_err(failure)?;
            if first.process_start_time_ticks != cgroup.process_start_time_ticks
                || first.cgroup_path != cgroup.cgroup_path
            {
                return Err(failure("YouTube process cgroup changed before release"));
            }
            child.release(b"GO\n").map_err(failure)?;
            Ok(cgroup)
        })();
        let (cgroup, preparation_error) = match preparation {
            Ok(cgroup) => (Some(cgroup), None),
            Err(error) => (None, Some(error)),
        };
        let result = child
            .wait(&mut || preparation_error.is_some())
            .map_err(failure)?;
        let output = [result.stdout.head.as_slice(), result.stdout.tail.as_slice()].concat();
        let errors = [result.stderr.head.as_slice(), result.stderr.tail.as_slice()].concat();
        let stdout = self.evidence.put_bytes(&output).map_err(failure)?;
        let stderr = self.evidence.put_bytes(&errors).map_err(failure)?;
        let execution=self.evidence.put_bytes(&serde_json::to_vec(&json!({"schema":"local-ai.youtube-execution.v1",
            "runtime":self.receipt,"mode":mode,"subject":subject,"limit":limit,"scope":unit,
            "cgroup":cgroup,"preparation_error":preparation_error,"process":{"process_id":result.process_id,"elapsed_ms":result.elapsed_ms,
                "termination":result.termination,"exit_code":result.exit_code,"exit_signal":result.exit_signal,
                "forced_kill":result.forced_kill,"process_group_kill_delivered":result.process_group_kill_delivered,
                "process_group_kill_error":result.process_group_kill_error},
            "stdout_sha256":stdout.sha256,"stdout_bytes":result.stdout.total_bytes,"stdout_complete":!result.stdout.truncated,
            "stderr_sha256":stderr.sha256,"stderr_bytes":result.stderr.total_bytes,"stderr_complete":!result.stderr.truncated})).map_err(failure)?).map_err(failure)?;
        if preparation_error.is_some() || !result.passed() || result.stdout.truncated {
            return Err(failure(format!(
                "YouTube metadata failed or exceeded its bound; execution evidence {}",
                execution.sha256
            )));
        }
        let body = output
            .strip_prefix(READY)
            .ok_or_else(|| failure("missing YouTube readiness prefix"))?;
        Ok((
            serde_json::from_slice(body).map_err(failure)?,
            execution.sha256,
        ))
    }
}



impl YoutubeProvider for LinuxYoutubeAdapter<'_> {
    fn search(&self, query: &str, limit: u16) -> Result<YoutubeSearchResult, AdapterFailure> {
        if !validate_youtube_query(query, limit) {
            return Err(failure("invalid bounded YouTube query"));
        }
        let (value, sha) = self.run("search", query, limit)?;
        parse_search(value, sha, limit)
    }
    fn metadata(&self, id: &str) -> Result<YoutubeMetadata, AdapterFailure> {
        if !valid_youtube_video_id(id) {
            return Err(failure("invalid YouTube video identifier"));
        }
        let (value, sha) = self.run("metadata", id, 1)?;
        parse_metadata(value, sha, id)
    }
}
