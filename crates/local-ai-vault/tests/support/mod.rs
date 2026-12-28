//! Native fixtures for custody tests. Credentials here are synthetic.

use std::path::Path;

pub fn make_public(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(windows)]
    {
        let _ = mode;
        let result = std::process::Command::new("icacls.exe")
            .arg(path)
            .args(["/grant", "*S-1-1-0:R"])
            .output()
            .unwrap();
        assert!(result.status.success(), "could not set fixture ACL");
    }
}

pub fn excluded_link(target: &Path, link: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
    #[cfg(windows)]
    {
        let target = if target.is_dir() {
            target
        } else {
            target.parent().unwrap()
        };
        let result = std::process::Command::new("cmd.exe")
            .args(["/D", "/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .unwrap();
        assert!(result.status.success(), "could not create fixture junction");
    }
}

#[allow(dead_code)] // Used by the staged-import fixture, alongside private-key tests.
pub fn remove_link(link: &Path) {
    #[cfg(unix)]
    std::fs::remove_file(link).unwrap();
    #[cfg(windows)]
    std::fs::remove_dir(link).unwrap();
}
