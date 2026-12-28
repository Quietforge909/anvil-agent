//! Native Windows file identities and directory pinning.

use super::{FileState, OpenError};
use std::{
    fs::{File, OpenOptions},
    io,
    mem::{MaybeUninit, size_of},
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    path::Path,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, COPY_FILE_COPY_SYMLINK, CopyFileExW, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_TAG_INFO, FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FileAttributeTagInfo, FileBasicInfo, GetFileInformationByHandle,
    GetFileInformationByHandleEx, MOVEFILE_WRITE_THROUGH, MoveFileExW, SetFileTime,
};

pub(super) fn invalid_component(name: &str) -> bool {
    if name.chars().any(|c| c < ' ' || "<>:\"|?*".contains(c)) || name.ends_with([' ', '.']) {
        return true;
    }
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|suffix| {
            matches!(
                suffix,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
}

pub(super) fn pin_relative_directory(
    root: &Path,
    relative: &str,
) -> io::Result<(std::path::PathBuf, Vec<File>)> {
    let mut path = root.to_owned();
    let mut ancestors = pin_directories(root)?;
    for part in relative.split('/') {
        path.push(part);
        ancestors.push(directory(&path)?);
    }
    Ok((path, ancestors))
}

pub fn component_eq(left: &str, right: &str) -> bool {
    use windows_sys::Win32::Globalization::{CSTR_EQUAL, CompareStringOrdinal};
    let left = left.encode_utf16().collect::<Vec<_>>();
    let right = right.encode_utf16().collect::<Vec<_>>();
    let (Ok(left_len), Ok(right_len)) = (i32::try_from(left.len()), i32::try_from(right.len()))
    else {
        return false;
    };
    // SAFETY: Both counted UTF-16 slices remain live, and no output pointers are used.
    unsafe {
        CompareStringOrdinal(left.as_ptr(), left_len, right.as_ptr(), right_len, 1) == CSTR_EQUAL
    }
}

pub(super) fn replace_file(source: &Path, target: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_RENAME_INFO, FileRenameInfoEx, SetFileInformationByHandle,
    };
    let source = OpenOptions::new()
        .access_mode(DELETE | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(source)?;
    if name_surrogate(&source)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Linked replacement rejected",
        ));
    }
    let name = target.as_os_str().encode_wide().collect::<Vec<_>>();
    let bytes = size_of::<FILE_RENAME_INFO>()
        .max(std::mem::offset_of!(FILE_RENAME_INFO, FileName) + (name.len() + 1) * 2);
    let mut storage = vec![0_u64; bytes.div_ceil(size_of::<u64>())];
    let info = storage.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    // SAFETY: u64 storage supplies native alignment and enough bytes for the
    // variable-sized structure and counted UTF-16 name. Parent/source handles
    // remain live. Flags request replace + POSIX reader semantics, without
    // bypassing read-only attributes or falling back to copy/delete.
    unsafe {
        (*info).Anonymous.Flags = 0x1 | 0x2;
        (*info).RootDirectory = std::ptr::null_mut();
        (*info).FileNameLength = (name.len() * 2) as u32;
        std::ptr::copy_nonoverlapping(name.as_ptr(), (*info).FileName.as_mut_ptr(), name.len());
    }
    // SAFETY: The initialized, sized buffer and the source handle stay valid
    // for this single same-directory kernel namespace operation.
    if unsafe {
        SetFileInformationByHandle(
            source.as_raw_handle(),
            FileRenameInfoEx,
            info.cast(),
            bytes as u32,
        )
    } == 0
    {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub(super) fn copy_file(source: &Path, target: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    let source = source
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let target = target
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    // SAFETY: Terminated paths come from pinned parents. Copy a raced symlink
    // as an entry rather than following its target; strict reopening rejects it.
    if unsafe {
        CopyFileExW(
            source.as_ptr(),
            target.as_ptr(),
            None,
            std::ptr::null(),
            std::ptr::null_mut(),
            COPY_FILE_COPY_SYMLINK,
        )
    } == 0
    {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub(super) fn open_write(path: &Path) -> Result<File, OpenError> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    if name_surrogate(&file)? {
        return Err(OpenError::ResolutionRejected);
    }
    if !file.metadata()?.is_file() {
        return Err(OpenError::NotRegular);
    }
    Ok(file)
}

pub(super) fn copy_creation_time(source: &File, target: &File) -> io::Result<()> {
    let mut info = MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
    // SAFETY: Exact output structure and both live native file handles.
    if unsafe { GetFileInformationByHandle(source.as_raw_handle(), info.as_mut_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The successful call filled the complete output structure.
    let info = unsafe { info.assume_init() };
    // SAFETY: Set only creation time; the pointer is live and the other inputs
    // are null so later content writes keep their own modification time.
    if unsafe {
        SetFileTime(
            target.as_raw_handle(),
            &info.ftCreationTime,
            std::ptr::null(),
            std::ptr::null(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn name_surrogate(file: &File) -> io::Result<bool> {
    let mut info = MaybeUninit::<FILE_ATTRIBUTE_TAG_INFO>::uninit();
    // SAFETY: the writable buffer exactly matches the requested Windows structure.
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileAttributeTagInfo,
            info.as_mut_ptr().cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful call initialized the complete structure.
    let info = unsafe { info.assume_init() };
    // Name-surrogate tags redirect path resolution; cloud placeholders can
    // carry a non-surrogate reparse tag and still represent the selected file.
    Ok(info.ReparseTag & 0x2000_0000 != 0)
}

fn directory(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    if name_surrogate(&file)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Linked directory is outside rooted access",
        ));
    }
    if !file.metadata()?.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            "Directory required",
        ));
    }
    Ok(file)
}

pub(super) fn pin_directories(path: &Path) -> io::Result<Vec<File>> {
    // Omitting FILE_SHARE_DELETE pins every ancestor until these handles close,
    // preventing a parent rename/reparse substitution between validation and open.
    path.ancestors()
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(directory)
        .collect()
}

pub(super) fn open_read(root: &Path, relative: &str) -> Result<(File, FileState), OpenError> {
    let mut path = root.to_owned();
    let mut parents = Vec::new();
    let parts = relative.split('/').collect::<Vec<_>>();
    for part in &parts[..parts.len() - 1] {
        path.push(part);
        parents.push(directory(&path).map_err(|e| {
            if e.kind() == io::ErrorKind::PermissionDenied {
                OpenError::ResolutionRejected
            } else {
                OpenError::Io(e)
            }
        })?);
    }
    path.push(parts[parts.len() - 1]);
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(&path)?;
    if name_surrogate(&file)? {
        return Err(OpenError::ResolutionRejected);
    }
    if !file.metadata()?.is_file() {
        return Err(OpenError::NotRegular);
    }
    let state = file_state(&file)?;
    Ok((file, state))
}

pub(super) fn file_state(file: &File) -> io::Result<FileState> {
    let mut info = MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
    let mut basic = MaybeUninit::<FILE_BASIC_INFO>::uninit();
    // SAFETY: both buffers exactly match the APIs and remain valid for each call.
    unsafe {
        if GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) == 0
            || GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FileBasicInfo,
                basic.as_mut_ptr().cast(),
                size_of::<FILE_BASIC_INFO>() as u32,
            ) == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    // SAFETY: both successful calls initialized their structures completely.
    let (info, basic) = unsafe { (info.assume_init(), basic.assume_init()) };
    let size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
    let (modified_seconds, modified_nanoseconds) = unix_time(basic.LastWriteTime);
    let (changed_seconds, changed_nanoseconds) = unix_time(basic.ChangeTime);
    let mode = if basic.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        0o040755
    } else if basic.FileAttributes & FILE_ATTRIBUTE_READONLY != 0 {
        0o100444
    } else {
        0o100644
    };
    Ok(FileState {
        device: u64::from(info.dwVolumeSerialNumber),
        inode: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
        size: i64::try_from(size)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "File size exceeds i64"))?,
        mode,
        links: u64::from(info.nNumberOfLinks),
        unix_owner: None,
        modified_seconds,
        modified_nanoseconds,
        changed_seconds,
        changed_nanoseconds,
    })
}

pub(super) fn rename_no_replace(source: &Path, target: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    let source = source
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let target = target
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    // SAFETY: paths originate from a pinned root and validated child names,
    // have no embedded NUL, and remain live. Omitting REPLACE_EXISTING and
    // COPY_ALLOWED preserves the same-volume no-replace rename contract.
    if unsafe { MoveFileExW(source.as_ptr(), target.as_ptr(), MOVEFILE_WRITE_THROUGH) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn unix_time(ticks: i64) -> (i64, i64) {
    let ticks = i128::from(ticks) - 116_444_736_000_000_000;
    // Dividing any i64 FILETIME by 10 million fits seconds in i64.
    (
        ticks.div_euclid(10_000_000) as i64,
        (ticks.rem_euclid(10_000_000) * 100) as i64,
    )
}
