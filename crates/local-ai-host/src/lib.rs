//! Native OS operations shared by the desktop backend and existing runtime.

pub mod filesystem;
pub mod boot_identity;
pub mod private_fs;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod windows_job;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod windows_security_handle;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod windows_text;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod windows_gpu;

/// Existing validated paths use a Win32 spelling for legacy shell adapters.
/// Root authorization/custody remains with the caller's native Root handles.
#[cfg(windows)]
pub fn shell_path(path:&std::path::Path)->std::io::Result<std::path::PathBuf> {
    dunce::canonicalize(path)
}

/// Recognize a canonical absolute path in the host's native spelling.
/// Windows accepts both the safe Win32 form and the verbatim form returned by
/// std; resolving a link or parent traversal still changes the path and fails.
pub fn is_canonical_path(path: &std::path::Path) -> std::io::Result<bool> {
    if !path.is_absolute() {
        return Ok(false);
    }
    let canonical = path.canonicalize()?;
    if canonical == path {
        return Ok(true);
    }
    #[cfg(windows)]
    {
        Ok(dunce::canonicalize(path)? == path)
    }
    #[cfg(not(windows))]
    {
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_and_verbatim_paths_work_but_parent_aliases_and_relative_paths_do_not() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("canonical root");
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir(root.join("child")).unwrap();
        assert!(is_canonical_path(&root).unwrap());
        assert!(is_canonical_path(&root.canonicalize().unwrap()).unwrap());
        assert!(!is_canonical_path(&root.join("child/..")).unwrap());
        assert!(!is_canonical_path(std::path::Path::new("relative")).unwrap());
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
pub mod windows_terminal;

#[cfg(windows)]
#[allow(unsafe_code)]
pub mod windows_priority;
