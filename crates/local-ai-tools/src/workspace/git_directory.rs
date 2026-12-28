//! Directory bindings retain Git discovery without requiring or creating a repository.
use super::*;

pub struct GitWorkspaceManager<'a> {
    binding: Binding<'a>,
}

enum Binding<'a> {
    Repository(GitRepositoryManager<'a>),
    #[cfg(windows)]
    UnavailableLimited {
        profile: GitWorkspaceProfile,
        profile_sha256: Sha256Digest,
        policy_sha256: Sha256Digest,
        receipt_sha256: Sha256Digest,
    },
    Directory {
        profile: GitWorkspaceProfile,
        evidence: &'a EvidenceStore,
        profile_sha256: Sha256Digest,
        policy_sha256: Sha256Digest,
        receipt_sha256: Sha256Digest,
        #[cfg(windows)]
        scoped: Option<super::super::git_scoped::WindowsGitScopedBinding>,
    },
}

#[derive(Serialize)]
struct DirectoryDiscovery {
    version: u32,
    execution_host: &'static str,
    selected_directory: PathBuf,
    repository_state: &'static str,
    configuration_sha256: Sha256Digest,
    git_path: PathBuf,
    git_sha256: Sha256Digest,
    git_version: String,
    discovery: GitCommandReceipt,
}

impl<'a> GitWorkspaceManager<'a> {
    /// Retains the original strict Git construction, validation and receipts.
    pub fn open(
        profile: GitWorkspaceProfile,
        evidence: &'a EvidenceStore,
    ) -> Result<Self, GitWorkspaceError> {
        Ok(Self {
            binding: Binding::Repository(GitRepositoryManager::open(profile, evidence)?),
        })
    }

    /// A plain directory is a valid desktop target. Discovery is read-only;
    /// candidate isolation constraints apply only when a repository is selected.
    pub fn open_for_directory(
        profile: GitWorkspaceProfile,
        evidence: &'a EvidenceStore,
    ) -> Result<Self, GitWorkspaceError> {
        Self::open_directory_bound(profile, evidence, #[cfg(windows)] None)
    }

    #[cfg(windows)]
    pub fn open_for_directory_scoped(
        profile: GitWorkspaceProfile,
        evidence: &'a EvidenceStore,
        scoped: super::super::git_scoped::WindowsGitScopedBinding,
    ) -> Result<Self, GitWorkspaceError> {
        Self::open_directory_bound(profile, evidence, Some(scoped))
    }

    fn open_directory_bound(
        mut profile: GitWorkspaceProfile,
        evidence: &'a EvidenceStore,
        #[cfg(windows)] scoped: Option<super::super::git_scoped::WindowsGitScopedBinding>,
    ) -> Result<Self, GitWorkspaceError> {
        normalize_directory_profile(&mut profile)?;
        verify_pinned_executable(&profile.git)?;
        #[cfg(windows)]
        if profile.mode == crate::process::WindowsAccessMode::Limited && scoped.is_none() {
            // No host Git discovery or candidate process is an acceptable
            // replacement for the as-yet unadmitted scoped Windows runner.
            let profile_sha256 = digest_json(&profile)?;
            let policy_sha256 = digest_json(&("windows-git-limited-unavailable-v1", &profile))?;
            let receipt = serde_json::json!({"version":1,"execution_host":"windows","mode":"limited","repository_state":"not_observed","available":false,"reason":"Limited Git is not wired to its scoped Windows runner; no Git process was run with Full access","configuration_sha256":profile_sha256,"policy_sha256":policy_sha256,"selected_directory":profile.repository_root,"git":profile.git});
            let receipt_sha256 = evidence.put_bytes(&serde_json::to_vec(&receipt)?)?.sha256;
            return Ok(Self {
                binding: Binding::UnavailableLimited {
                    profile,
                    profile_sha256,
                    policy_sha256,
                    receipt_sha256,
                },
            });
        }
        let version =
            run_git_command_bound(&profile, evidence, &profile.repository_root, &["--version"], "directory.version", #[cfg(windows)] scoped.as_ref())?;
        if version.text.trim_end() != profile.git_version {
            return Err(GitWorkspaceError::InvalidProfile("Git version drift"));
        }
        let (repository, receipt_sha256) = discover(&profile, evidence, #[cfg(windows)] scoped.as_ref())?;
        if repository {
            return Ok(Self { binding: Binding::Repository(GitRepositoryManager::open_bound(profile, evidence, #[cfg(windows)] scoped)?) });
        }
        let profile_sha256 = digest_json(&profile)?;
        // This identifies native/read-only discovery, not a candidate sandbox.
        let policy_sha256 = digest_json(&(
            "directory-git-discovery-v1",
            std::env::consts::OS,
            &profile,
            "not_repository",
        ))?;
        Ok(Self {
            binding: Binding::Directory {
                profile,
                evidence,
                profile_sha256,
                policy_sha256,
                receipt_sha256,
                #[cfg(windows)]
                scoped,
            },
        })
    }

    pub fn profile(&self) -> &GitWorkspaceProfile {
        match &self.binding {
            Binding::Repository(core) => core.profile(),
            Binding::Directory { profile, .. } => profile,
            #[cfg(windows)]
            Binding::UnavailableLimited { profile, .. } => profile,
        }
    }
    pub fn profile_sha256(&self) -> Sha256Digest {
        match &self.binding {
            Binding::Repository(core) => core.profile_sha256(),
            Binding::Directory { profile_sha256, .. } => *profile_sha256,
            #[cfg(windows)]
            Binding::UnavailableLimited { profile_sha256, .. } => *profile_sha256,
        }
    }
    pub fn isolation_profile_sha256(&self) -> Sha256Digest {
        match &self.binding {
            Binding::Repository(core) => core.isolation_profile_sha256(),
            Binding::Directory { policy_sha256, .. } => *policy_sha256,
            #[cfg(windows)]
            Binding::UnavailableLimited { policy_sha256, .. } => *policy_sha256,
        }
    }
    pub fn git_common_directory(&self) -> Option<&Path> {
        match &self.binding {
            Binding::Repository(core) => Some(core.git_common_directory()),
            Binding::Directory { .. } => None,
            #[cfg(windows)]
            Binding::UnavailableLimited { .. } => None,
        }
    }
    pub fn object_format(&self) -> Option<&str> {
        match &self.binding {
            Binding::Repository(core) => Some(core.object_format()),
            Binding::Directory { .. } => None,
            #[cfg(windows)]
            Binding::UnavailableLimited { .. } => None,
        }
    }
    pub fn directory_binding_evidence_sha256(&self) -> Option<Sha256Digest> {
        match &self.binding {
            Binding::Directory { receipt_sha256, .. } => Some(*receipt_sha256),
            Binding::Repository(_) => None,
            #[cfg(windows)]
            Binding::UnavailableLimited { receipt_sha256, .. } => Some(*receipt_sha256),
        }
    }

    fn repository(&self) -> Result<&GitRepositoryManager<'a>, GitWorkspaceError> {
        match &self.binding {
            Binding::Repository(core) => Ok(core),
            #[cfg(windows)]
            Binding::UnavailableLimited { .. } => Err(GitWorkspaceError::InvalidProfile(
                "Limited Git is not wired to its scoped Windows runner; no Git process was run with Full access",
            )),
            Binding::Directory {
                profile, evidence,
                #[cfg(windows)] scoped,
                ..
            } => {
                let (exists, discovery_evidence_sha256) = discover(profile, evidence, #[cfg(windows)] scoped.as_ref())?;
                // Never execute using the previous nonrepository action pin if
                // Git was initialized later. The next assembly binds its real
                // repository identity before granting any Git effects.
                if exists {
                    Err(GitWorkspaceError::RepositoryBindingChanged {
                        root: profile.repository_root.clone(),
                        discovery_evidence_sha256,
                    })
                } else {
                    Err(GitWorkspaceError::NotRepository {
                        root: profile.repository_root.clone(),
                        discovery_evidence_sha256,
                    })
                }
            }
        }
    }

    pub fn create_candidate(
        &self,
        id: ActionId,
        revision: &str,
        at: i64,
    ) -> Result<GitCandidateReceipt, GitWorkspaceError> {
        self.repository()?.create_candidate(id, revision, at)
    }
    pub fn verify_candidate_for_execution(
        &self,
        receipt: &GitCandidateReceipt,
        at: i64,
    ) -> Result<GitCandidateExecutionReceipt, GitWorkspaceError> {
        self.repository()?
            .verify_candidate_for_execution(receipt, at)
    }
    pub fn seal_candidate(
        &self,
        id: ActionId,
        base_commit: &str,
        base_tree: &str,
        at: i64,
    ) -> Result<GitCandidateSealReceipt, GitWorkspaceError> {
        self.repository()?
            .seal_candidate(id, base_commit, base_tree, at)
    }
    pub fn attest_candidate(
        &self,
        id: ActionId,
        base_commit: &str,
        base_tree: &str,
        tree: &str,
        commit: &str,
        at: i64,
    ) -> Result<GitCandidateAttestationReceipt, GitWorkspaceError> {
        self.repository()?
            .attest_candidate(id, base_commit, base_tree, tree, commit, at)
    }
    pub fn promote_candidate(
        &self,
        bundle: &ValidatedCandidateBundle,
        at: i64,
    ) -> Result<GitCandidatePromotionReceipt, GitWorkspaceError> {
        self.repository()?.promote_candidate(bundle, at)
    }
}

fn normalize_directory_profile(profile: &mut GitWorkspaceProfile) -> Result<(), GitWorkspaceError> {
    #[cfg(windows)]
    let invalid_platform = false; // typed access mode is retained; Limited becomes unavailable above
    #[cfg(not(windows))]
    let invalid_platform = platform_profile_invalid(profile);
    if profile.version != PROFILE_VERSION
        || profile.git.name != "git"
        || profile.git_version.trim().is_empty()
        || profile.git_version.len() > 256
        || invalid_platform
        || profile.setup_timeout_ms == 0
        || profile.setup_timeout_ms > 10 * 60 * 1_000
        || profile.materialization_timeout_ms == 0
        || profile.materialization_timeout_ms > 60 * 60 * 1_000
        || profile.terminate_grace_ms == 0
        || profile.terminate_grace_ms > 60_000
        || profile.maximum_output_bytes == 0
        || profile.maximum_output_bytes > 64 * 1024 * 1024
    {
        return Err(GitWorkspaceError::InvalidProfile("shape or limits"));
    }
    profile.repository_root = canonical_directory(&profile.repository_root)?;
    profile.candidates_root = canonical_directory(&profile.candidates_root)?;
    Ok(())
}

fn discover(
    profile: &GitWorkspaceProfile,
    evidence: &EvidenceStore,
    #[cfg(windows)] scoped: Option<&super::super::git_scoped::WindowsGitScopedBinding>,
) -> Result<(bool, Sha256Digest), GitWorkspaceError> {
    verify_pinned_executable(&profile.git)?;
    let arguments = [
        "-C",
        path_text(&profile.repository_root)?,
        "rev-parse",
        "--absolute-git-dir",
    ];
    let mut environment = profile
        .fixed_environment
        .iter()
        .map(|(k, v)| (OsString::from(k), OsString::from(v)))
        .collect::<BTreeMap<_, _>>();
    environment.insert("LC_ALL".into(), "C".into());
    environment.insert("LANG".into(), "C".into());
    environment.insert("GIT_OPTIONAL_LOCKS".into(), "0".into());
    let spec = BoundedCommandSpec {
        program: profile.git.path.clone(),
        arguments: native_git_arguments(&arguments),
        environment: native_git_environment(environment),
        current_directory: profile.repository_root.clone(),
        timeout: Duration::from_millis(profile.setup_timeout_ms),
        terminate_grace: Duration::from_millis(profile.terminate_grace_ms),
        readiness_timeout: Duration::from_secs(1),
        readiness_prefix: None,
        max_stdout_bytes: profile.maximum_output_bytes,
        max_stderr_bytes: profile.maximum_output_bytes,
    };
    #[cfg(windows)]
    let (output, scoped_execution_evidence_sha256) = run_native_git_spec(profile, evidence, &spec, "directory.discover", scoped)?;
    #[cfg(target_os = "linux")]
    let output = BoundedChild::spawn(&spec)?.wait(&mut || false)?;
    if output.stdout.truncated || output.stderr.truncated {
        return Err(GitWorkspaceError::MalformedGitOutput);
    }
    let stdout = output.stdout.retained_bytes();
    let stderr = output.stderr.retained_bytes();
    let out = evidence.put_bytes(&stdout)?;
    let err = evidence.put_bytes(&stderr)?;
    let repository = output.termination == BoundedCommandTermination::Completed
        && output.exit_code == Some(0)
        && output.exit_signal.is_none();
    if !repository
        && !(output.termination == BoundedCommandTermination::Completed
            && output.exit_code == Some(128)
            && output.exit_signal.is_none()
            && stdout.is_empty()
            && String::from_utf8_lossy(&stderr)
                .trim()
                .starts_with("fatal: not a git repository (or any of the parent directories):"))
    {
        return Err(GitWorkspaceError::GitCommandFailed {
            summary: String::from_utf8_lossy(&stderr).trim().to_owned(),
        });
    }
    let receipt = DirectoryDiscovery {
        version: 1,
        execution_host: std::env::consts::OS,
        selected_directory: profile.repository_root.clone(),
        repository_state: if repository {
            "repository_discovered"
        } else {
            "not_repository"
        },
        configuration_sha256: digest_json(profile)?,
        git_path: profile.git.path.clone(),
        git_sha256: profile.git.sha256,
        git_version: profile.git_version.clone(),
        discovery: GitCommandReceipt {
            #[cfg(windows)]
            scoped_execution_evidence_sha256,
            arguments: arguments.iter().map(|s| s.to_string()).collect(),
            elapsed_ms: output.elapsed_ms,
            exit_code: output.exit_code.unwrap(),
            stdout_bytes: stdout.len() as u64,
            stdout_sha256: Sha256Digest::hash(&stdout),
            stdout_evidence_sha256: out.sha256,
            stderr_bytes: stderr.len() as u64,
            stderr_sha256: Sha256Digest::hash(&stderr),
            stderr_evidence_sha256: err.sha256,
        },
    };
    Ok((
        repository,
        evidence.put_bytes(&serde_json::to_vec(&receipt)?)?.sha256,
    ))
}

#[cfg(all(test, windows))]
mod limited_admission_tests {
    use super::*;
    #[test]
    fn limited_git_retains_pins_and_unknown_repository_receipt_without_any_git_process() {
        let t = tempfile::tempdir().unwrap();
        let project = t.path().join("project");
        let candidates = t.path().join("candidates");
        fs::create_dir(&project).unwrap();
        fs::create_dir(&candidates).unwrap();
        let executable = local_ai_host::windows_text::system_directory()
            .unwrap()
            .join("cmd.exe")
            .canonicalize()
            .unwrap();
        let mut profile = GitWorkspaceProfile {
            #[cfg(windows)]
            runtime_tree: None,
            version: 1,
            git: crate::process::PinnedExecutable {
                name: "git".into(),
                sha256: Sha256Digest::hash(&fs::read(&executable).unwrap()),
                path: executable,
            },
            git_version: "fixture identity only; never execute cmd as git".into(),
            mode: crate::process::WindowsAccessMode::Limited,
            repository_root: project.canonicalize().unwrap(),
            candidates_root: candidates.canonicalize().unwrap(),
            fixed_environment: BTreeMap::new(),
            setup_timeout_ms: 1000,
            materialization_timeout_ms: 1000,
            terminate_grace_ms: 100,
            maximum_output_bytes: 1024,
        };
        let evidence = EvidenceStore::open(t.path().join("evidence")).unwrap();
        let manager = GitWorkspaceManager::open_for_directory(profile.clone(), &evidence).unwrap();
        let proof = manager.directory_binding_evidence_sha256().unwrap();
        let verified = evidence.verify(proof).unwrap();
        let bytes = evidence
            .read_verified(proof, verified.bytes, 65536)
            .unwrap();
        let receipt: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(receipt["available"], false);
        assert_eq!(receipt["repository_state"], "not_observed");
        assert!(
            receipt.get("discovery").is_none(),
            "No fabricated Git command receipt"
        );
        let denied = manager
            .create_candidate(ActionId::new(), "HEAD", 1)
            .unwrap_err();
        assert!(
            denied
                .to_string()
                .contains("no Git process was run with Full access")
        );
        assert_eq!(fs::read_dir(&candidates).unwrap().count(), 0);
        assert!(!project.join(".git").exists());
        profile.git.sha256 = Sha256Digest::hash(b"wrong pinned executable");
        assert!(GitWorkspaceManager::open_for_directory(profile, &evidence).is_err());
    }
}
