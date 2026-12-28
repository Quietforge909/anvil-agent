//! Native Windows launch beneath the retained Git workspace state machine.
//! Full access is explicit; these receipts identify native execution, not a
//! Linux sandbox or an operating-system network boundary.
use super::types::GitWorkspaceError;
use crate::process::{PinnedExecutable, ProcessRunRequest, ProcessStreamOutput, WindowsAccessMode};
use local_ai_core::Sha256Digest;
use local_ai_isolation::{
    BoundedChild, BoundedCommandSpec, BoundedCommandTermination, BoundedStreamReceipt,
};
use local_ai_store::EvidenceStore;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, ffi::OsString, path::PathBuf, time::Duration};

#[derive(Clone, Debug, Serialize)]
pub(super) struct WindowsGitLaunchProfile {
    pub git: PinnedExecutable,
    pub workspace_root: PathBuf,
    pub git_admin_path: PathBuf,
    pub repository_root: PathBuf,
    pub fixed_environment: BTreeMap<String, String>,
    pub mode: WindowsAccessMode,
    pub maximum_timeout_ms: u64,
    pub terminate_grace_ms: u64,
    pub maximum_stdout_bytes: usize,
    pub maximum_stderr_bytes: usize,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsGitProcessOutput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scoped_execution_evidence_sha256: Option<Sha256Digest>,
    pub execution_host: String,
    pub mode: WindowsAccessMode,
    pub program: String,
    pub program_path: PathBuf,
    pub program_sha256: Sha256Digest,
    /// Retained compatibility name for the exact native execution-policy
    /// identity. This is not a claim of Linux filesystem/network confinement.
    pub isolation_profile_sha256: Sha256Digest,
    pub arguments: Vec<String>,
    pub working_directory: PathBuf,
    pub elapsed_ms: u64,
    pub termination: String,
    pub exit_code: Option<i32>,
    pub exit_signal: Option<i32>,
    pub forced_kill: bool,
    pub stdout: ProcessStreamOutput,
    pub stderr: ProcessStreamOutput,
}

pub(super) struct WindowsGitProcessRunner<'a> {
    profile: WindowsGitLaunchProfile,
    evidence: &'a EvidenceStore,
    policy: Sha256Digest,
    scoped: Option<ScopedGitRunner>,
}
struct ScopedGitRunner {
    binding: super::git_scoped::WindowsGitScopedBinding,
    workspace: super::types::GitWorkspaceProfile,
    preparation: super::git_preparation::NativeGitPreparation,
    phase: String,
}
impl<'a> WindowsGitProcessRunner<'a> {
    pub fn new(
        profile: WindowsGitLaunchProfile,
        evidence: &'a EvidenceStore,
    ) -> Result<Self, GitWorkspaceError> {
        if profile.mode != WindowsAccessMode::Full
            || profile.git.name != "git"
            || profile.maximum_timeout_ms == 0
        {
            return Err(GitWorkspaceError::InvalidProfile(
                "native Windows Git requires its explicit Full profile",
            ));
        }
        crate::verify_pinned_executable(&profile.git)?;
        for path in [
            &profile.workspace_root,
            &profile.git_admin_path,
            &profile.repository_root,
        ] {
            if !local_ai_host::is_canonical_path(path)? || !path.is_dir() {
                return Err(GitWorkspaceError::InvalidProfile(
                    "native Git directory identity",
                ));
            }
        }
        let policy = Sha256Digest::hash(&serde_json::to_vec(&(
            "native-windows-git-launch-v1",
            &profile,
        ))?);
        Ok(Self {
            profile,
            evidence,
            policy,
            scoped: None,
        })
    }
    pub(super) fn new_scoped(
        profile: WindowsGitLaunchProfile,
        evidence: &'a EvidenceStore,
        binding: super::git_scoped::WindowsGitScopedBinding,
        workspace: super::types::GitWorkspaceProfile,
        preparation: super::git_preparation::NativeGitPreparation,
        phase: &str,
    ) -> Result<Self, GitWorkspaceError> {
        if profile.mode != WindowsAccessMode::Limited || profile.git != workspace.git
            || preparation.candidate_path.as_ref() != Some(&profile.workspace_root)
            || preparation.git_admin_path.as_ref() != Some(&profile.git_admin_path)
            || workspace.repository_root != profile.repository_root
        { return Err(GitWorkspaceError::CandidateIdentityMismatch); }
        preparation.retain(&workspace, evidence)?;
        let policy = policy_digest(&profile)?;
        Ok(Self { profile, evidence, policy,
            scoped: Some(ScopedGitRunner { binding, workspace, preparation, phase: phase.into() }) })
    }
    pub fn profile(&self) -> &WindowsGitLaunchProfile {
        &self.profile
    }
    pub fn isolation_profile_sha256(&self) -> Sha256Digest {
        self.policy
    }
    pub fn run(
        &self,
        request: &ProcessRunRequest,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<WindowsGitProcessOutput, GitWorkspaceError> {
        if request.program != "git"
            || request.timeout_ms == 0
            || request.timeout_ms > self.profile.maximum_timeout_ms
            || request
                .working_directory
                .as_deref()
                .is_some_and(|value| value != ".")
        {
            return Err(GitWorkspaceError::InvalidProfile("native Git request"));
        }
        crate::verify_pinned_executable(&self.profile.git)?;
        let mut environment = self.profile.fixed_environment.clone();
        environment.extend(request.environment.clone());
        let arguments = request
            .arguments
            .iter()
            .map(|arg| native_argument(arg))
            .collect::<Vec<_>>();
        let spec = BoundedCommandSpec {
            program: self.profile.git.path.clone(),
            arguments: arguments.iter().map(OsString::from).collect(),
            environment: native_environment(
                environment
                    .into_iter()
                    .map(|(key, value)| (key.into(), value.into()))
                    .collect(),
            ),
            current_directory: self.profile.workspace_root.clone(),
            timeout: Duration::from_millis(request.timeout_ms),
            terminate_grace: Duration::from_millis(self.profile.terminate_grace_ms),
            readiness_timeout: Duration::from_secs(1),
            readiness_prefix: None,
            max_stdout_bytes: self.profile.maximum_stdout_bytes,
            max_stderr_bytes: self.profile.maximum_stderr_bytes,
        };
        let (result, scoped_execution_evidence_sha256) = if let Some(scoped) = &self.scoped {
            let preparation_sha = scoped.preparation.retain(&scoped.workspace, self.evidence)?;
            let (result, proof) = scoped.binding.execute(&scoped.workspace, self.evidence, &spec,
                &scoped.phase, scoped.preparation.directories(preparation_sha)?, cancelled)?;
            (result, Some(proof))
        } else { (BoundedChild::spawn(&spec)?.wait(cancelled)?, None) };
        Ok(WindowsGitProcessOutput {
            scoped_execution_evidence_sha256,
            execution_host: "windows".into(),
            mode: self.profile.mode,
            program: "git".into(),
            program_path: self.profile.git.path.clone(),
            program_sha256: self.profile.git.sha256,
            isolation_profile_sha256: self.policy,
            arguments,
            working_directory: self.profile.workspace_root.clone(),
            elapsed_ms: result.elapsed_ms,
            termination: match result.termination {
                BoundedCommandTermination::Completed => "completed",
                BoundedCommandTermination::Cancelled => "cancelled",
                BoundedCommandTermination::TimedOut => "timed_out",
            }
            .into(),
            exit_code: result.exit_code,
            exit_signal: None,
            forced_kill: result.forced_kill,
            stdout: retain(self.evidence, &result.stdout)?,
            stderr: retain(self.evidence, &result.stderr)?,
        })
    }
}
pub(super) fn policy_digest(profile: &WindowsGitLaunchProfile) -> Result<Sha256Digest, GitWorkspaceError> {
    crate::verify_pinned_executable(&profile.git)?;
    for path in [&profile.workspace_root, &profile.git_admin_path, &profile.repository_root] {
        if !local_ai_host::is_canonical_path(path)? || !path.is_dir() {
            return Err(GitWorkspaceError::InvalidProfile("native Git directory identity"));
        }
    }
    Ok(Sha256Digest::hash(&serde_json::to_vec(&("native-windows-git-launch-v1", profile))?))
}
fn retain(
    evidence: &EvidenceStore,
    stream: &BoundedStreamReceipt,
) -> Result<ProcessStreamOutput, GitWorkspaceError> {
    let bytes = stream.retained_bytes();
    let receipt = evidence.put_bytes(&bytes)?;
    Ok(ProcessStreamOutput {
        head_text: String::from_utf8_lossy(&stream.head).into_owned(),
        tail_text: String::from_utf8_lossy(&stream.tail).into_owned(),
        total_bytes: stream.total_bytes,
        retained_bytes: bytes.len() as u64,
        truncated: stream.truncated,
        retained_sha256: Sha256Digest::hash(&bytes),
        retained_evidence_sha256: receipt.sha256,
    })
}

/// Git for Windows consumes Win32 paths; retain canonical verbatim spellings in
/// requests/receipts and normalize only the actual process boundary.
pub(super) fn native_argument(value: &str) -> String {
    if let Some(path) = value.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{path}")
    } else if let Some(path) = value.strip_prefix(r"\\?\") {
        path.to_owned()
    } else {
        value.to_owned()
    }
}
pub(super) fn native_environment(
    environment: BTreeMap<OsString, OsString>,
) -> BTreeMap<OsString, OsString> {
    environment
        .into_iter()
        .map(|(key, value)| {
            let normalized = if key == "GIT_ALTERNATE_OBJECT_DIRECTORIES" {
                value.to_str().map(|text| {
                    text.split(';')
                        .map(native_argument)
                        .collect::<Vec<_>>()
                        .join(";")
                })
            } else {
                value.to_str().map(native_argument)
            };
            (key, normalized.map(OsString::from).unwrap_or(value))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn process_paths_normalize_only_windows_verbatim_prefixes() {
        assert_eq!(
            native_argument(r"\\?\F:\shared Ω\candidate"),
            r"F:\shared Ω\candidate"
        );
        assert_eq!(
            native_argument(r"\\?\UNC\server\share\candidate"),
            r"\\server\share\candidate"
        );
        assert_eq!(native_argument("HEAD^{commit}"), "HEAD^{commit}");
        let environment = native_environment(BTreeMap::from([(
            OsString::from("GIT_ALTERNATE_OBJECT_DIRECTORIES"),
            OsString::from(r"\\?\F:\objects;\\?\D:\other"),
        )]));
        assert_eq!(
            environment[&OsString::from("GIT_ALTERNATE_OBJECT_DIRECTORIES")],
            OsString::from(r"F:\objects;D:\other")
        );
    }
    #[test]
    fn native_receipt_schema_does_not_invent_linux_runtime_identities() {
        let schema = serde_json::to_value(schemars::schema_for!(WindowsGitProcessOutput)).unwrap();
        let fields = schema["properties"].as_object().unwrap();
        assert!(fields.contains_key("execution_host") && fields.contains_key("mode"));
        for key in [
            "bubblewrap_sha256",
            "sandbox_helper_sha256",
            "landlock_abi",
            "seccomp_profile",
        ] {
            assert!(!fields.contains_key(key));
        }
    }
}
