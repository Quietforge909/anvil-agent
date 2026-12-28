//! Native private journal IO under the retained cumulative platform lifecycle.
//! No project access policy lives here. These checks concern platform state.
use super::{CumulativePlatformError, MAX_IDENTITY_BYTES};
use local_ai_host::{filesystem::{Root, file_state}, private_fs};
use serde::{Serialize, de::DeserializeOwned};
use std::{fs::{self, File}, io::{Read, Write}, path::Path};

pub(super) fn create_private_directory(path: &Path) -> Result<(), CumulativePlatformError> {
    match fs::symlink_metadata(path) {
        Ok(_) => validate_private_directory(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            private_fs::create_directory(path)?;
            sync_directory(path.parent().ok_or(CumulativePlatformError::UnsafeStateObject)?)?;
            validate_private_directory(path)
        }
        Err(error) => Err(error.into()),
    }
}

pub(super) fn validate_private_directory(path: &Path) -> Result<(), CumulativePlatformError> {
    let _root = Root::open(path)?;
    if !fs::symlink_metadata(path)?.is_dir() || !private_fs::is_owner_private(path)? {
        return Err(CumulativePlatformError::UnsafeStateObject);
    }
    Ok(())
}

pub(super) fn prepare_private_file(path: &Path) -> Result<(), CumulativePlatformError> {
    match fs::symlink_metadata(path) {
        Ok(_) => validate_private_file(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let root = Root::open(path.parent().ok_or(CumulativePlatformError::UnsafeStateObject)?)?;
            let name = path.file_name().and_then(|name|name.to_str())
                .ok_or(CumulativePlatformError::UnsafeStateObject)?;
            root.create_private_child(name,false).map_err(std::io::Error::other)?.sync_all()?;
            sync_directory(root.path())?;
            validate_private_file(path)
        }
        Err(error) => Err(error.into()),
    }
}

pub(super) fn validate_private_file(path: &Path) -> Result<(), CumulativePlatformError> {
    let file = crate::private_state::open_read(path)?;
    if file_state(&file)?.links != 1 {
        return Err(CumulativePlatformError::UnsafeStateObject);
    }
    Ok(())
}

pub(super) fn open_private_lock(path: &Path) -> Result<File, CumulativePlatformError> {
    let root = Root::open(path.parent().ok_or(CumulativePlatformError::UnsafeStateObject)?)?;
    let name = path.file_name().and_then(|name|name.to_str())
        .ok_or(CumulativePlatformError::UnsafeStateObject)?;
    Ok(crate::private_state::open_lock_file(&root,name)?)
}

pub(super) fn write_new_private_json<T: Serialize>(path: &Path,value: &T) -> Result<(), CumulativePlatformError> {
    let bytes = serde_json::to_vec_pretty(value)?;
    if bytes.len() as u64 > MAX_IDENTITY_BYTES {
        return Err(CumulativePlatformError::IdentityTooLarge);
    }
    let root = Root::open(path.parent().ok_or(CumulativePlatformError::UnsafeStateObject)?)?;
    let name = path.file_name().and_then(|name|name.to_str())
        .ok_or(CumulativePlatformError::UnsafeStateObject)?;
    let mut file = root.create_private_child(name,false).map_err(std::io::Error::other)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    validate_private_file(path)
}

pub(super) fn read_private_json<T: DeserializeOwned>(path: &Path) -> Result<T,CumulativePlatformError> {
    let file = crate::private_state::open_read(path)?;
    if file.metadata()?.len() > MAX_IDENTITY_BYTES {
        return Err(CumulativePlatformError::IdentityTooLarge);
    }
    let mut bytes = Vec::new();
    file.take(MAX_IDENTITY_BYTES+1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_IDENTITY_BYTES {
        return Err(CumulativePlatformError::IdentityTooLarge);
    }
    Ok(serde_json::from_slice(&bytes)?)
}

pub(super) fn sync_directory(path: &Path) -> Result<(),CumulativePlatformError> {
    Ok(private_fs::sync_directory(path)?)
}
