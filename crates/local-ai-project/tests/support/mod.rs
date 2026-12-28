//! Host-native fixtures for the same project contracts.

use std::{io, path::Path};

pub fn excluded_link(target: impl AsRef<Path>, link: impl AsRef<Path>) -> io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link)
    }
    #[cfg(windows)]
    {
        // Directory junctions exercise native name-surrogate rejection without
        // requiring developer mode or elevated symbolic-link privileges.
        let link = link.as_ref();
        let target = if target.as_ref().is_dir() {
            target.as_ref()
        } else {
            link.parent().unwrap()
        };
        let result = std::process::Command::new("cmd.exe")
            .args(["/D", "/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()?;
        if !result.status.success() {
            return Err(io::Error::other(
                String::from_utf8_lossy(&result.stderr).into_owned(),
            ));
        }
        Ok(())
    }
}
