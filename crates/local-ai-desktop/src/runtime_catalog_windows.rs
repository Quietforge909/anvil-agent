//! Native OS glue beneath the one cumulative runtime session/catalog.
use super::*;
use local_ai_host::{filesystem::Root, private_fs};
use local_ai_tools::process::{
    ProcessToolIdentity,
    native_windows::{
        WindowsDurableTerminalManager, WindowsProcessManager, terminal_tools,
        tools::{self as process_tools, NativeProcessToolError},
    },
};
use std::{fs::File, io, path::Path};

pub(super) fn process_tool_registration(
    identity: &ProcessToolIdentity,
    manager: &WindowsProcessManager,
) -> Result<ToolRegistration, local_ai_tools::CatalogError> {
    let mut registrations = process_tools::registrations(identity, manager)?
        .into_iter()
        .filter(|r| r.descriptor.name.as_str() == local_ai_tools::process::names::RUN);
    let registration =
        registrations
            .next()
            .ok_or(local_ai_tools::CatalogError::InvalidDescriptor(
                "native immediate process registration missing",
            ))?;
    if registrations.next().is_some() {
        return Err(local_ai_tools::CatalogError::InvalidDescriptor(
            "duplicate native immediate process registration",
        ));
    }
    Ok(registration)
}
pub(super) fn durable_process_job_tool_registrations(
    identity: &ProcessToolIdentity,
    manager: &WindowsProcessManager,
) -> Result<Vec<ToolRegistration>, local_ai_tools::CatalogError> {
    Ok(process_tools::registrations(identity, manager)?
        .into_iter()
        .filter(|r| r.descriptor.name.as_str() != local_ai_tools::process::names::RUN)
        .collect())
}
pub(super) fn durable_terminal_tool_registrations(
    identity: &ProcessToolIdentity,
    manager: &WindowsDurableTerminalManager,
) -> Result<Vec<ToolRegistration>, local_ai_tools::CatalogError> {
    terminal_tools::windows_durable_terminal_tool_registrations(identity, manager)
}
pub(super) fn native_error(
    error: impl std::error::Error + Send + Sync + 'static,
) -> CumulativeToolCatalogError {
    CumulativeToolCatalogError::Io(io::Error::other(error))
}
pub(super) fn job_observation_error(error: &NativeProcessToolError) -> (String, bool) {
    (
        error.to_string(),
        matches!(error, NativeProcessToolError::UnknownJob),
    )
}
pub(super) fn named_workers(
    process: &WindowsProcessManager,
    terminal: &WindowsDurableTerminalManager,
) -> Vec<(String, Option<String>)> {
    let mut workers = Vec::new();
    if let Ok(names) = local_ai_tools::process::terminal_facade::names(
        &terminal.profile().state_root,
        terminal.configuration_sha256(),
    ) {
        workers.extend(
            names
                .into_iter()
                .map(|(id, name)| (format!("terminal:{id}"), name)),
        );
    }
    if let Ok(names) = process_tools::named_jobs(process) {
        workers.extend(
            names
                .into_iter()
                .map(|(id, name)| (format!("job:{id}"), name)),
        );
    }
    workers
}
pub(super) fn observe_job(
    manager: &WindowsProcessManager,
    target: &str,
) -> Result<Value, (String, bool)> {
    process_tools::observe_job(manager, target).map_err(|error| job_observation_error(&error))
}
pub(super) fn create_overlay_file(path: &Path) -> Result<File, CumulativeToolCatalogError> {
    Ok(private_fs::create_file(path, false)?)
}
pub(super) fn overwrite_overlay_file(
    workspace: &Path,
    path: &Path,
) -> Result<File, CumulativeToolCatalogError> {
    let parent = path
        .parent()
        .ok_or(CumulativeToolCatalogError::DraftOverlayInvalid)?;
    if !parent.starts_with(workspace) {
        return Err(CumulativeToolCatalogError::DraftOverlayInvalid);
    }
    let parent = Root::open(parent)?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or(CumulativeToolCatalogError::DraftOverlayInvalid)?;
    if path.exists() {
        let file = parent.open_write_child(name).map_err(native_error)?;
        file.set_len(0)?;
        Ok(file)
    } else {
        Ok(parent
            .create_private_child(name, false)
            .map_err(native_error)?)
    }
}
pub(super) fn create_overlay_parents(
    workspace: &Path,
    target: &Path,
) -> Result<(), CumulativeToolCatalogError> {
    let parent = target
        .parent()
        .ok_or(CumulativeToolCatalogError::DraftOverlayInvalid)?;
    let relative = parent
        .strip_prefix(workspace)
        .map_err(|_| CumulativeToolCatalogError::DraftOverlayInvalid)?;
    let mut current = workspace.to_path_buf();
    for component in relative.components() {
        if !matches!(component, std::path::Component::Normal(_)) {
            return Err(CumulativeToolCatalogError::DraftOverlayInvalid);
        }
        current.push(component.as_os_str());
        if !current.exists() {
            private_fs::create_directory(&current)?;
        }
        let pinned = Root::open(&current)?;
        if pinned.path() != current.canonicalize()? {
            return Err(CumulativeToolCatalogError::DraftOverlayInvalid);
        }
        if !private_fs::is_owner_private(pinned.path())? {
            return Err(CumulativeToolCatalogError::DraftOverlayInvalid);
        }
    }
    Ok(())
}
pub(super) fn sync_overlay_directory(path: &Path) -> Result<(), CumulativeToolCatalogError> {
    let _pin = Root::open(path)?;
    Ok(private_fs::sync_directory(path)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    #[test]
    fn native_overlay_files_use_private_acl_and_preserve_complete_content_on_overwrite() {
        let temporary = tempfile::tempdir().unwrap();
        let workspace = temporary.path().join("overlay \u{03a9}");
        private_fs::create_directory(&workspace).unwrap();
        let target = workspace.join("nested/target.txt");
        create_overlay_parents(&workspace, &target).unwrap();
        let mut file = create_overlay_file(&target).unwrap();
        file.write_all(b"complete copied snapshot\n").unwrap();
        file.sync_all().unwrap();
        drop(file);
        let mut file = overwrite_overlay_file(&workspace, &target).unwrap();
        file.write_all(b"first accepted chunk\nsecond accepted chunk\n")
            .unwrap();
        file.sync_all().unwrap();
        drop(file);
        let parent = Root::open(target.parent().unwrap()).unwrap();
        let (mut file, _) = parent.open_read("target.txt").unwrap();
        let mut text = String::new();
        file.read_to_string(&mut text).unwrap();
        assert_eq!(text, "first accepted chunk\nsecond accepted chunk\n");
        assert!(private_fs::is_owner_private(&workspace).unwrap());
        assert!(private_fs::is_owner_private(&target).unwrap());
        sync_overlay_directory(target.parent().unwrap()).unwrap();
        sync_overlay_directory(&workspace).unwrap();
        let escaped = temporary.path().join("outside/target.txt");
        assert!(create_overlay_parents(&workspace, &escaped).is_err());
        assert!(!escaped.parent().unwrap().exists());
    }
    #[test]
    fn native_uncreated_job_reservations_remain_unadvertised() {
        let absent = job_observation_error(&NativeProcessToolError::UnknownJob);
        assert!(absent.1);
        let mut terminals = Vec::new();
        let mut writable = Vec::new();
        let mut jobs = Vec::new();
        let mut workers = Vec::new();
        super::super::record_worker_observation(
            "job:uncreated",
            Err(absent),
            &mut terminals,
            &mut writable,
            &mut jobs,
            &mut workers,
        );
        assert!(jobs.is_empty());
        assert_eq!(workers[0].1["state"], "not_registered");
    }
}

#[cfg(test)]
mod overlay_publication_tests {
    use super::*;
    use std::io::Write;
    #[test]
    fn publication_closes_open_receipt_before_windows_directory_rename() {
        let parent=tempfile::tempdir().unwrap();
        let staging=tempfile::Builder::new().prefix(".draft-overlay-staging-").tempdir_in(parent.path()).unwrap();
        let mut receipt=create_overlay_file(&staging.path().join("draft-overlay.json")).unwrap();
        receipt.write_all(b"durable receipt").unwrap();receipt.sync_all().unwrap();
        let target=parent.path().join("published");
        super::super::publish_draft_overlay(staging,receipt,&target).unwrap();
        assert_eq!(std::fs::read(target.join("draft-overlay.json")).unwrap(),b"durable receipt");
        assert_eq!(std::fs::read_dir(parent.path()).unwrap().count(),1);
    }
}
