//! Retained typed program authority. This is never synthesized as a shell call.
use super::super::scoped_launcher::{LauncherSeed, NativeScopedWindowsLauncher};
use super::*;
use crate::process::scoped_windows::{ScopedDirectoryAccess, ScopedInvocation};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum GrantRole {
    ReadOnly,
    ReadExecute,
    ReadWrite,
}
impl GrantRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::ReadExecute => "read_execute",
            Self::ReadWrite => "read_write",
        }
    }
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScopedGrantSource {
    pub version: u16,
    pub launcher: LauncherSeed,
    pub invocation: ScopedInvocation,
    pub directory: PathBuf,
    pub role: GrantRole,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub preflight:Option<super::super::scoped_launcher::preflight::Reference>,
}
impl ScopedGrantSource {
    /// Cleanup authenticates the original retained authority, not the current
    /// availability of a scratch tree which the owned process may have deleted.
    fn verify_cleanup(&self) -> Result<NativeScopedWindowsLauncher> {
        if self.version != 1 {
            return Err(WindowsProcessError::IdentityMismatch);
        }
        self.invocation
            .verify_identity()
            .map_err(|_| WindowsProcessError::IdentityMismatch)?;
        let launcher = self.launcher.open()?;
        if let Some(reference)=&self.preflight {
            super::super::scoped_launcher::preflight::verify_reference(&launcher,&self.invocation,reference,false)?;
        }
        if self.invocation.authority != launcher.authority
            || self.launcher.service != launcher.service
            || !self.directory.is_absolute()
        {
            return Err(WindowsProcessError::IdentityMismatch);
        }
        launcher
            .evidence
            .verify(self.invocation.request.request_evidence_sha256)
            .map_err(|_| WindowsProcessError::IdentityMismatch)?;
        let requested = self.invocation.request.directories.iter().any(|scope| {
            scope.root == self.directory
                && self.role
                    == match scope.access {
                        ScopedDirectoryAccess::ReadOnly => GrantRole::ReadOnly,
                        ScopedDirectoryAccess::ReadWrite => GrantRole::ReadWrite,
                    }
        });
        let runtime = self.role == GrantRole::ReadExecute
            && self
                .invocation
                .request
                .runtime_read_execute
                .iter()
                .any(|tree| tree.root == self.directory);
        if !requested && !runtime {
            return Err(WindowsProcessError::IdentityMismatch);
        }
        Ok(launcher)
    }
    pub fn verify(&self) -> Result<NativeScopedWindowsLauncher> {
        if self.version != 1 {
            return Err(WindowsProcessError::IdentityMismatch);
        }
        let launcher = self.launcher.open()?;
        if let Some(reference)=&self.preflight {
            super::super::scoped_launcher::preflight::verify_reference(&launcher,&self.invocation,reference,true)?;
        }else{
            launcher.verify_invocation(&self.invocation)?;
        }
        let directory = self.directory.canonicalize()?;
        let requested = self.invocation.request.directories.iter().any(|scope| {
            scope.root.canonicalize().ok().as_ref() == Some(&directory)
                && self.role
                    == match scope.access {
                        ScopedDirectoryAccess::ReadOnly => GrantRole::ReadOnly,
                        ScopedDirectoryAccess::ReadWrite => GrantRole::ReadWrite,
                    }
        });
        let runtime = self.role == GrantRole::ReadExecute
            && self
                .invocation
                .request
                .runtime_read_execute
                .iter()
                .any(|scope| scope.root.canonicalize().ok().as_ref() == Some(&directory));
        if !requested && !runtime {
            return Err(WindowsProcessError::IdentityMismatch);
        }
        Ok(launcher)
    }
}
pub(super) fn source(record: &LeaseRecord) -> Result<(ScopedGrantSource, PinnedExecutable)> {
    retained_source(record, false)
}
pub(super) fn source_for_launch(
    record: &LeaseRecord,
) -> Result<(ScopedGrantSource, PinnedExecutable)> {
    retained_source(record, true)
}
fn retained_source(
    record: &LeaseRecord,
    launch: bool,
) -> Result<(ScopedGrantSource, PinnedExecutable)> {
    let root = Root::open(
        record
            .request_path
            .parent()
            .ok_or(WindowsProcessError::IdentityMismatch)?,
    )?;
    let name = record
        .request_path
        .file_name()
        .and_then(|v| v.to_str())
        .ok_or(WindowsProcessError::IdentityMismatch)?;
    let (source, sha) = super::super::read::<ScopedGrantSource>(&root, name)?;
    if sha != record.request_sha256 {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    let launcher = if launch {
        source.verify()?
    } else {
        source.verify_cleanup()?
    };
    Ok((source, launcher.profile.supervisor.clone()))
}

/// A private scratch remains in owner custody while its exact retained grant
/// adds one owned ACE. No unrelated SID, changed object, or extra ACE qualifies.
pub(in crate::process::native_windows) fn verify_private_custody(
    launcher: &NativeScopedWindowsLauncher,
    invocation: &ScopedInvocation,
    path: &Path,
) -> std::io::Result<bool> {
    use base64::Engine;
    let fail =
        || std::io::Error::other("Scoped scratch custody does not match its retained owned grant");
    if private_fs::is_owner_private(path)? {
        return Ok(true);
    }
    invocation.verify_identity().map_err(|_| fail())?;
    if invocation.authority != launcher.authority {
        return Err(fail());
    }
    let access = launcher.profile.project_access.as_ref().ok_or_else(fail)?;
    let chat = invocation
        .authority
        .conversation_id
        .to_string()
        .replace('-', "");
    let container = invocation.container_id().replace('-', "");
    let name =
        scope_name(&chat, path, &container, Some(GrantRole::ReadWrite)).map_err(|_| fail())?;
    let scope = Root::open(&access.state_root.join(name)).map_err(|_| fail())?;
    if !private_fs::is_owner_private(scope.path())? {
        return Err(fail());
    }
    let (journal, _) = read_grant::<Journal>(&scope, "grant.json").map_err(|_| fail())?;
    let key = &invocation.invocation_sha256().to_string()[..32];
    let lease = journal.leases.get(key).ok_or_else(fail)?;
    let (source, _) = retained_source(lease, false).map_err(|_| fail())?;
    if journal.version != 1
        || !journal.dirty
        || journal.chat != chat
        || journal.project != path
        || journal.adapter != access.adapter
        || journal.container_id.as_deref() != Some(container.as_str())
        || journal.grant_role != Some(GrantRole::ReadWrite)
        || source.role != GrantRole::ReadWrite
        || source.directory != path
        || source.invocation != *invocation
        || source.launcher.profile != launcher.profile
        || source.launcher.service != launcher.service
        || source.launcher.authority != launcher.authority
        || source.launcher.evidence_root != launcher.evidence.root()
        || journal.prepared["version"] != 1
        || journal.prepared["chat"] != container
        || !same_path(&journal.prepared["directory"], path)
    {
        return Err(fail());
    }
    let file = private_fs::open_security_file(path, false)?;
    let state = local_ai_host::filesystem::file_state(&file)?;
    let identity = format!("{:08x}:{:016x}", state.device, state.inode);
    let records = journal.prepared["records"].as_array().ok_or_else(fail)?;
    let mut matching = records.iter().filter(|entry| {
        same_path(&entry["path"], path)
            && entry["identity"] == identity
            && entry["added"] == true
            && entry["parent_metadata"] != true
    });
    let record = matching.next().ok_or_else(fail)?;
    if matching.next().is_some() {
        return Err(fail());
    }
    let before = base64::engine::general_purpose::STANDARD
        .decode(record["before"].as_str().ok_or_else(fail)?)
        .map_err(|_| fail())?;
    let ace = base64::engine::general_purpose::STANDARD
        .decode(record["ace"].as_str().ok_or_else(fail)?)
        .map_err(|_| fail())?;
    private_fs::is_owner_private_with_exact_acl_delta(&file, &before, &ace)
}
