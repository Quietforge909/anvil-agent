//! Child-process path spelling only. Canonical profile paths and held custody
//! remain unchanged; Chromium's downloadPath does not accept verbatim TEMP.
use std::{
    io,
    path::{Path, PathBuf},
};

pub(super) fn for_child(path: &Path) -> io::Result<PathBuf> {
    #[cfg(windows)]
    {
        // Reject device namespaces before attempting filesystem access.
        ordinary_windows_spelling(path)?;
        let pinned = local_ai_host::filesystem::Root::open(path).map_err(io::Error::other)?;
        // Reuse the host's existing compatibility conversion where possible.
        // dunce deliberately retains UNC and long verbatim paths; construct
        // those from components instead of rewriting arbitrary substrings.
        let compatible = local_ai_host::shell_path(pinned.path())?;
        let ordinary = ordinary_windows_spelling(&compatible)?;
        let represented =
            local_ai_host::filesystem::Root::open(&ordinary).map_err(io::Error::other)?;
        let original = pinned.identity()?;
        let actual = represented.identity()?;
        if pinned.path() != represented.path()
            || original.device != actual.device
            || original.inode != actual.inode
        {
            return Err(io::Error::other(
                "Browser TEMP spelling changed physical directory identity",
            ));
        }
        Ok(ordinary)
    }
    #[cfg(not(windows))]
    {
        Ok(path.to_path_buf())
    }
}

#[cfg(windows)]
fn ordinary_windows_spelling(path: &Path) -> io::Result<PathBuf> {
    use std::{
        ffi::OsString,
        path::{Component, Prefix},
    };
    fn invalid() -> io::Error {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Browser TEMP requires an ordinary absolute DOS/UNC directory spelling",
        )
    }
    fn component(value: &std::ffi::OsStr) -> io::Result<()> {
        let value = value.to_str().ok_or_else(invalid)?;
        local_ai_host::filesystem::validate_relative(value).map_err(|_| invalid())
    }
    if !path.is_absolute() {
        return Err(invalid());
    }
    let mut parts = path.components();
    let Some(Component::Prefix(prefix)) = parts.next() else {
        return Err(invalid());
    };
    let mut result = match prefix.kind() {
        Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => {
            PathBuf::from(format!("{}:\\", char::from(letter)))
        }
        Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => {
            component(server)?;
            component(share)?;
            let mut value = OsString::from("\\\\");
            value.push(server);
            value.push("\\");
            value.push(share);
            value.push("\\");
            PathBuf::from(value)
        }
        _ => return Err(invalid()),
    };
    for part in parts {
        match part {
            Component::RootDir => {}
            Component::Normal(value) => {
                component(value)?;
                result.push(value);
            }
            _ => return Err(invalid()),
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    #[test]
    fn dos_and_unc_spellings_preserve_components_without_device_namespaces() {
        for (source, expected) in [
            (r"\\?\C:\safe\café", r"C:\safe\café"),
            (r"C:\safe\café", r"C:\safe\café"),
            (r"\\?\UNC\server\share\safe", r"\\server\share\safe"),
            (r"\\server\share\safe", r"\\server\share\safe"),
        ] {
            assert_eq!(
                ordinary_windows_spelling(Path::new(source)).unwrap(),
                PathBuf::from(expected)
            );
        }
        for unsupported in [
            r"\\.\NUL",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1",
            r"\\?\Volume{00000000-0000-0000-0000-000000000000}\tmp",
            r"C:relative",
            r"relative",
            r"\\?\C:\unsafe.\tmp",
            r"\\?\C:\NUL\tmp",
        ] {
            assert!(
                ordinary_windows_spelling(Path::new(unsupported)).is_err(),
                "{unsupported}"
            );
        }
    }
    #[cfg(windows)]
    #[test]
    fn compatible_temp_keeps_exact_canonical_directory_identity_and_long_paths() {
        let temp = tempfile::tempdir().unwrap();
        let original = temp.path().join("native café");
        std::fs::create_dir(&original).unwrap();
        for root in [original.canonicalize().unwrap(), {
            let mut long = original.clone();
            while long.as_os_str().len() < 280 {
                long = long.join("long-native-temp-directory");
            }
            std::fs::create_dir_all(&long).unwrap();
            long.canonicalize().unwrap()
        }] {
            let before = root.clone();
            let presented = for_child(&root).unwrap();
            assert!(!presented.as_os_str().to_string_lossy().starts_with(r"\\?\"));
            assert_eq!(presented.canonicalize().unwrap(), root);
            let first = local_ai_host::filesystem::Root::open(&root)
                .unwrap()
                .identity()
                .unwrap();
            let second = local_ai_host::filesystem::Root::open(&presented)
                .unwrap()
                .identity()
                .unwrap();
            assert_eq!((first.device, first.inode), (second.device, second.inode));
            assert_eq!(root, before);
        }
        assert!(for_child(&original.join("missing")).is_err());
    }
    #[cfg(not(windows))]
    #[test]
    fn non_windows_temp_spelling_is_unchanged() {
        for value in ["/tmp/native café", "relative", "//unchanged/path"] {
            assert_eq!(for_child(Path::new(value)).unwrap(), PathBuf::from(value));
        }
    }
}
