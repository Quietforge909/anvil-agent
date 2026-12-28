//! Win32 ownership and DACL adapter. Raw pointers never escape this module.

use std::{
    ffi::c_void,
    fs::{File, OpenOptions},
    io,
    mem::size_of,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr::null_mut,
};
use windows_sys::Win32::{
    Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree},
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
        Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
            ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
            SE_FILE_OBJECT, SetSecurityInfo,
        },
        DACL_SECURITY_INFORMATION, EqualSid, GROUP_SECURITY_INFORMATION, GetAce,
        GetSecurityDescriptorControl, GetSecurityDescriptorDacl, GetSecurityDescriptorGroup,
        GetSecurityDescriptorOwner, GetTokenInformation, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSID, SE_DACL_AUTO_INHERITED, SE_DACL_PROTECTED,
        SECURITY_ATTRIBUTES, SetFileSecurityW, TOKEN_QUERY, TOKEN_USER, TokenUser,
        UNPROTECTED_DACL_SECURITY_INFORMATION,
    },
    Storage::FileSystem::{
        CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_APPEND_DATA, FILE_ATTRIBUTE_NORMAL,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        GetFinalPathNameByHandleW, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
    },
    System::{
        SystemServices::ACCESS_ALLOWED_ACE_TYPE,
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
};

struct LocalAllocation(*mut c_void);

pub(super) fn capture_security_descriptor(file: &File) -> io::Result<Vec<u8>> {
    let information =
        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let mut descriptor = null_mut();
    // SAFETY: the handle is live; Windows allocates the returned descriptor.
    let error = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            information,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    let descriptor = LocalAllocation(descriptor);
    descriptor_bytes(descriptor.0)
}

fn descriptor_bytes(descriptor: *mut c_void) -> io::Result<Vec<u8>> {
    let information =
        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let mut text = null_mut();
    let mut length = 0;
    // SAFETY: descriptor remains owned and the output allocation is owned below.
    if unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION_1,
            information,
            &mut text,
            &mut length,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let _allocation = LocalAllocation(text.cast());
    // Windows reports allocation capacity, not string length. Read only the
    // initialized, NUL-terminated string; spare buffer space is not SDDL.
    if text.is_null() || length == 0 {
        return Err(io::Error::other(
            "Missing native security descriptor string",
        ));
    }
    let mut used = 0usize;
    while used < length as usize {
        // SAFETY: the API guarantees a NUL-terminated string inside this
        // allocation. Stop at that terminator without reading spare capacity.
        if unsafe { *text.add(used) } == 0 {
            break;
        }
        used += 1;
    }
    if used == length as usize {
        return Err(io::Error::other(
            "Unterminated native security descriptor string",
        ));
    }
    // SAFETY: only the initialized units before the observed NUL are included.
    let units = unsafe { std::slice::from_raw_parts(text, used) };
    Ok(String::from_utf16(units)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
        .into_bytes())
}

pub(super) fn apply_security_descriptor(file: &File, bytes: &[u8]) -> io::Result<()> {
    let text =
        std::str::from_utf8(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if text.is_empty() || text.contains('\0') || text.len() > 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid native security descriptor",
        ));
    }
    let descriptor = descriptor_from_sddl(text)?;
    let mut owner = null_mut();
    let mut group = null_mut();
    let mut dacl = null_mut();
    let mut defaulted = 0;
    let mut present = 0;
    let mut control = 0;
    let mut revision = 0;
    // SAFETY: only Windows-parsed, owned descriptors reach these APIs. No raw
    // pointers or binary offsets from persisted bytes are trusted.
    let complete = unsafe {
        GetSecurityDescriptorOwner(descriptor.0, &mut owner, &mut defaulted) != 0
            && GetSecurityDescriptorGroup(descriptor.0, &mut group, &mut defaulted) != 0
            && GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut dacl, &mut defaulted) != 0
            && GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) != 0
    };
    if !complete {
        return Err(io::Error::last_os_error());
    }
    if owner.is_null() || group.is_null() || present == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Incomplete native security descriptor",
        ));
    }
    let protection = if control & SE_DACL_PROTECTED != 0 {
        PROTECTED_DACL_SECURITY_INFORMATION
    } else {
        UNPROTECTED_DACL_SECURITY_INFORMATION
    };
    let mut capacity = 512usize;
    let path = loop {
        let mut units = vec![0u16; capacity];
        // SAFETY: the live handle is held without SHARE_DELETE; Windows writes
        // at most the supplied UTF-16 capacity and returns required length.
        let length = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                units.as_mut_ptr(),
                u32::try_from(capacity).map_err(io::Error::other)?,
                0,
            )
        };
        if length == 0 {
            return Err(io::Error::last_os_error());
        }
        if length as usize >= capacity {
            capacity = (length as usize)
                .checked_add(1)
                .ok_or_else(|| io::Error::other("Security object path exceeds memory"))?;
            continue;
        }
        units.truncate(length as usize);
        break std::path::PathBuf::from(std::ffi::OsString::from_wide(&units));
    };
    let parent = crate::filesystem::Root::open(
        path.parent()
            .ok_or_else(|| io::Error::other("Security object has no parent"))?,
    )?;
    let target = open_security_file(
        &parent.path().join(
            path.file_name()
                .ok_or_else(|| io::Error::other("Missing security object name"))?,
        ),
        false,
    )?;
    let original = crate::filesystem::file_state(file)?;
    let current = crate::filesystem::file_state(&target)?;
    if (original.device, original.inode) != (current.device, current.inode) {
        return Err(io::Error::other("Security target path changed"));
    }
    if control & SE_DACL_AUTO_INHERITED != 0 {
        // SAFETY: Windows-parsed owner/group/DACL pointers remain alive and
        // the exact target handle is pinned above. The current inheritance
        // model requires SetSecurityInfo; SetFileSecurityW drops its AI flag.
        // Directory callers restore staged parents before creating descendants,
        // since this API propagates inheritable ACEs to existing children.
        let error = unsafe {
            SetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION
                    | GROUP_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | protection,
                owner,
                group,
                dacl,
                null_mut(),
            )
        };
        if error != 0 {
            return Err(io::Error::from_raw_os_error(error as i32));
        }
    } else {
        let native = native_path(&path)?;
        // SAFETY: the complete descriptor is Windows-parsed; pinned parent and
        // target handles retain this exact identity. The legacy API preserves
        // the observed legacy inheritance model without introducing AI.
        if unsafe {
            SetFileSecurityW(
                native.as_ptr(),
                OWNER_SECURITY_INFORMATION
                    | GROUP_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | protection,
                descriptor.0,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    if capture_security_descriptor(file)? != bytes {
        return Err(io::Error::other(
            "Native security descriptor readback differs",
        ));
    }
    Ok(())
}

pub(super) fn open_security_file(path: &Path, write: bool) -> io::Result<File> {
    let parent = crate::filesystem::Root::open(path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Security object needs a parent",
        )
    })?)?;
    let path = parent.path().join(path.file_name().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "Missing security object name")
    })?);
    let access =
        READ_CONTROL | FILE_READ_ATTRIBUTES | if write { WRITE_DAC | WRITE_OWNER } else { 0 };
    let file = OpenOptions::new()
        .access_mode(access)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&path)?;
    if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Linked security object",
        ));
    }
    let before = crate::filesystem::file_state(&file)?;
    if !(file.metadata()?.is_file() || file.metadata()?.is_dir()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Unsupported security object",
        ));
    }
    // The live handle omits SHARE_DELETE; identity is not inferred from a path.
    let after = crate::filesystem::file_state(&file)?;
    if before.device != after.device || before.inode != after.inode {
        return Err(io::Error::other("Security object identity changed"));
    }
    Ok(file)
}

/// Create a genuinely new child with the filesystem's native default security,
/// under a caller-pinned parent. No inherited control bits are approximated or
/// rewritten; Windows derives owner/group and the inherited DACL itself.
pub(super) fn create_inheriting_child(
    parent: &crate::filesystem::Root,
    name: &str,
    directory: bool,
) -> io::Result<File> {
    crate::filesystem::validate_relative(name).map_err(io::Error::other)?;
    if name.contains('/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "A direct child name is required",
        ));
    }
    let path = parent.path().join(name);
    let native = native_path(&path)?;
    if directory {
        // SAFETY: a validated new direct-child path under a pinned parent;
        // NULL security attributes intentionally selects native inheritance.
        if unsafe { CreateDirectoryW(native.as_ptr(), std::ptr::null()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        return open_security_file(&path, false);
    }
    // SAFETY: CREATE_NEW cannot replace an owner entry; the NULL descriptor uses
    // native filesystem inheritance. The returned handle is uniquely owned.
    let handle = unsafe {
        CreateFileW(
            native.as_ptr(),
            GENERIC_WRITE | READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateFileW returned this new valid owned handle; no other owner
    // closes it after ownership is transferred to File.
    Ok(unsafe { File::from_raw_handle(handle) })
}

pub(super) fn create_file_like(source: &File, target: &Path) -> io::Result<File> {
    let mut descriptor = null_mut();
    // SAFETY: The source handle is live and Windows owns the output allocation.
    let error = unsafe {
        GetSecurityInfo(
            source.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    let allocation = LocalAllocation(descriptor);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: allocation.0,
        bInheritHandle: 0,
    };
    let path = target
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    // SAFETY: The live descriptor and terminated name remain valid. CREATE_NEW
    // never replaces an existing recovery entry, and omitting SHARE_DELETE pins
    // this destination throughout the subsequent copy.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_READ | GENERIC_WRITE | WRITE_DAC,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateFileW transferred this new handle, owned exactly once.
    Ok(File::from(unsafe { OwnedHandle::from_raw_handle(handle) }))
}

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // SAFETY: allocations held here come from the documented LocalAlloc APIs.
        unsafe {
            LocalFree(self.0);
        }
    }
}

struct UserToken(Vec<usize>);

impl UserToken {
    fn current() -> io::Result<Self> {
        let mut token = null_mut();
        // SAFETY: token is an initialized output pointer; the process pseudo-handle
        // is valid, and the resulting real token handle is owned exactly once.
        let handle = unsafe {
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err(io::Error::last_os_error());
            }
            OwnedHandle::from_raw_handle(token)
        };
        let mut bytes = 0;
        // SAFETY: a zero-length query only writes the required buffer size.
        unsafe {
            GetTokenInformation(handle.as_raw_handle(), TokenUser, null_mut(), 0, &mut bytes);
        }
        if bytes < size_of::<TOKEN_USER>() as u32 {
            return Err(io::Error::last_os_error());
        }
        let mut buffer = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
        // SAFETY: the aligned buffer has at least bytes bytes, as reported by Windows.
        if unsafe {
            GetTokenInformation(
                handle.as_raw_handle(),
                TokenUser,
                buffer.as_mut_ptr().cast(),
                bytes,
                &mut bytes,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(buffer))
    }

    fn sid(&self) -> PSID {
        // SAFETY: GetTokenInformation returned a TOKEN_USER and its SID in the
        // same stable allocation, which lives for the duration of every use.
        unsafe { (*self.0.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }

    fn sid_text(&self) -> io::Result<String> {
        let mut sid_text = null_mut();
        // SAFETY: sid belongs to a live token buffer; Windows returns LocalAlloc memory.
        if unsafe { ConvertSidToStringSidW(self.sid(), &mut sid_text) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let _sid_allocation = LocalAllocation(sid_text.cast());
        let mut length = 0;
        // SAFETY: the API returned a NUL-terminated UTF-16 SID string.
        let sid = unsafe {
            while *sid_text.add(length) != 0 {
                length += 1;
            }
            String::from_utf16(std::slice::from_raw_parts(sid_text, length))
        }
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(sid)
    }

    fn descriptor(&self) -> io::Result<LocalAllocation> {
        let sid = self.sid_text()?;
        descriptor_from_sddl(&format!("O:{sid}D:P(A;OICI;FA;;;{sid})"))
    }
}

pub(super) fn current_user_sid() -> io::Result<String> {
    UserToken::current()?.sid_text()
}

fn descriptor_from_sddl(text: &str) -> io::Result<LocalAllocation> {
    let sddl = text.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
    let mut descriptor = null_mut();
    // SAFETY: sddl is NUL terminated and live; the result is LocalAlloc memory.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(LocalAllocation(descriptor))
}

fn native_path(path: &Path) -> io::Result<Vec<u16>> {
    let mut value = path.as_os_str().encode_wide().collect::<Vec<_>>();
    if value.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Path contains NUL",
        ));
    }
    value.push(0);
    Ok(value)
}

fn attributes(descriptor: &LocalAllocation) -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    }
}

pub(super) fn create_directory(path: &Path) -> io::Result<()> {
    let path = native_path(path)?;
    let descriptor = UserToken::current()?.descriptor()?;
    let attributes = attributes(&descriptor);
    // SAFETY: both pointers remain live for the call. Creation applies the
    // private descriptor atomically and fails if the target already exists.
    if unsafe { CreateDirectoryW(path.as_ptr(), &attributes) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn create_file(path: &Path, append: bool) -> io::Result<File> {
    let path = native_path(path)?;
    let descriptor = UserToken::current()?.descriptor()?;
    let attributes = attributes(&descriptor);
    let access = if append {
        FILE_APPEND_DATA
    } else {
        GENERIC_WRITE
    };
    // SAFETY: arguments are valid for the call. CREATE_NEW never overwrites,
    // and OPEN_REPARSE_POINT avoids following a substituted leaf link.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateFileW returned a unique owned handle, now transferred to File.
    Ok(unsafe { File::from_raw_handle(handle) })
}

// Parse only the bounded ACL envelope/ACE lengths. Persisted bytes are never
// cast to native security pointers; SID checks use the live Windows descriptor.
fn acl_entries(bytes: &[u8]) -> Option<Vec<&[u8]>> {
    if bytes.len() < 8 || bytes.len() > u16::MAX as usize {
        return None;
    }
    let size = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
    let count = u16::from_le_bytes([bytes[4], bytes[5]]) as usize;
    if size != bytes.len() || !matches!(bytes[0], 2 | 4) {
        return None;
    }
    let mut entries = Vec::new();
    let mut offset = 8;
    for _ in 0..count {
        let header = bytes.get(offset..offset + 4)?;
        let length = u16::from_le_bytes([header[2], header[3]]) as usize;
        if length < 4 || !length.is_multiple_of(4) {
            return None;
        }
        entries.push(bytes.get(offset..offset.checked_add(length)?)?);
        offset += length;
    }
    // ACL capacity may include unused bytes, but only zero padding is admitted.
    bytes
        .get(offset..)?
        .iter()
        .all(|byte| *byte == 0)
        .then_some(entries)
}

pub(super) fn is_owner_private_with_exact_acl_delta(
    file: &File,
    before_acl: &[u8],
    own_ace: &[u8],
) -> io::Result<bool> {
    let Some(before) = acl_entries(before_acl) else {
        return Ok(false);
    };
    if before.len() != 1
        || before[0] == own_ace
        || file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || file.metadata()?.permissions().readonly()
    {
        return Ok(false);
    }
    let user = UserToken::current()?;
    let mut owner = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: the caller owns a live handle; all outputs live in allocation.
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let allocation = LocalAllocation(descriptor);
    let mut control = 0;
    let mut revision = 0;
    // SAFETY: allocation is the security descriptor returned by Windows.
    if unsafe { GetSecurityDescriptorControl(allocation.0, &mut control, &mut revision) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if owner.is_null() || dacl.is_null() || control & SE_DACL_PROTECTED == 0 {
        return Ok(false);
    }
    // SAFETY: owner, ACL and its ACE pointers remain inside the live descriptor.
    unsafe {
        if EqualSid(owner, user.sid()) == 0 || (*dacl).AceCount != 2 {
            return Ok(false);
        }
        let mut owner_count = 0;
        let mut delta_count = 0;
        for index in 0..2 {
            let mut ace = null_mut();
            if GetAce(dacl, index, &mut ace) == 0 {
                return Err(io::Error::last_os_error());
            }
            let header = &*ace.cast::<ACE_HEADER>();
            let bytes = std::slice::from_raw_parts(ace.cast::<u8>(), usize::from(header.AceSize));
            if bytes == own_ace {
                delta_count += 1;
                continue;
            }
            if bytes != before[0]
                || header.AceType != ACCESS_ALLOWED_ACE_TYPE as u8
                || usize::from(header.AceSize) < size_of::<ACCESS_ALLOWED_ACE>()
            {
                return Ok(false);
            }
            let allowed = &*ace.cast::<ACCESS_ALLOWED_ACE>();
            if EqualSid(
                std::ptr::addr_of!(allowed.SidStart).cast_mut().cast(),
                user.sid(),
            ) == 0
            {
                return Ok(false);
            }
            owner_count += 1;
        }
        Ok(owner_count == 1 && delta_count == 1)
    }
}

pub(super) fn is_private(path: &Path) -> io::Result<bool> {
    let file = OpenOptions::new()
        .access_mode(READ_CONTROL)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Ok(false);
    }
    let user = UserToken::current()?;
    let mut owner = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: output pointers are initialized. File owns the live handle.
    // Owner and ACL refer into the returned LocalAlloc security descriptor.
    let error = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    let allocation = LocalAllocation(descriptor);
    let mut control = 0;
    let mut revision = 0;
    // SAFETY: allocation is a valid descriptor from GetSecurityInfo.
    if unsafe { GetSecurityDescriptorControl(allocation.0, &mut control, &mut revision) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if dacl.is_null() || owner.is_null() || control & SE_DACL_PROTECTED == 0 {
        return Ok(false);
    }
    // SAFETY: owner and ACL remain valid while allocation is held. We require
    // exactly one allow ACE for the current user, with no public/inherited ACEs.
    unsafe {
        if EqualSid(owner, user.sid()) == 0 || (*dacl).AceCount != 1 {
            return Ok(false);
        }
        let mut ace = null_mut();
        if GetAce(dacl, 0, &mut ace) == 0 {
            return Err(io::Error::last_os_error());
        }
        let header = &*ace.cast::<ACE_HEADER>();
        if header.AceType != ACCESS_ALLOWED_ACE_TYPE as u8
            || usize::from(header.AceSize) < size_of::<ACCESS_ALLOWED_ACE>()
        {
            return Ok(false);
        }
        let ace = &*ace.cast::<ACCESS_ALLOWED_ACE>();
        Ok(EqualSid(
            std::ptr::addr_of!(ace.SidStart).cast_mut().cast(),
            user.sid(),
        ) != 0)
    }
}

pub(super) fn restrict(path: &Path) -> io::Result<()> {
    let file = OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_DAC)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Linked private state object",
        ));
    }
    let user = UserToken::current()?;
    let mut owner = null_mut();
    let mut old = null_mut();
    // SAFETY: file owns the handle, outputs are initialized and the descriptor
    // allocation owns the returned owner SID until the comparison completes.
    let error = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut old,
        )
    };
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    let _old = LocalAllocation(old);
    // SAFETY: owner is either NULL or a valid SID from the retained descriptor.
    if owner.is_null() || unsafe { EqualSid(owner, user.sid()) } == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Private state must belong to the current user",
        ));
    }
    let descriptor = user.descriptor()?;
    let mut present = 0;
    let mut defaulted = 0;
    let mut dacl = null_mut();
    // SAFETY: descriptor is live and initialized; its DACL remains owned until set.
    if unsafe { GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut dacl, &mut defaulted) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }
    if present == 0 || dacl.is_null() {
        return Err(io::Error::other("Missing private DACL"));
    }
    // SAFETY: dacl belongs to descriptor and file is live. Only its DACL is set.
    let error = unsafe {
        SetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            dacl,
            null_mut(),
        )
    };
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw_acl(text: &str) -> Vec<u8> {
        let descriptor = descriptor_from_sddl(text).unwrap();
        let mut present = 0;
        let mut defaulted = 0;
        let mut acl: *mut ACL = null_mut();
        // SAFETY: Windows parsed the descriptor and owns the bounded ACL.
        unsafe {
            assert_ne!(
                GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut acl, &mut defaulted),
                0
            );
            assert!(!acl.is_null());
            std::slice::from_raw_parts(acl.cast::<u8>(), (*acl).AclSize as usize).to_vec()
        }
    }

    #[test]
    fn exact_acl_delta_accepts_only_original_private_owner_and_one_recorded_ace() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("private-grant");
        create_directory(&path).unwrap();
        let file = open_security_file(&path, true).unwrap();
        let sid = current_user_sid().unwrap();
        let original = format!("O:{sid}G:{sid}D:P(A;OICI;FA;;;{sid})");
        apply_security_descriptor(&file, original.as_bytes()).unwrap();
        let before = raw_acl(&original);
        let delta = raw_acl("D:P(A;;FR;;;S-1-15-2-1234)");
        let own = acl_entries(&delta).unwrap()[0];
        assert!(!is_owner_private_with_exact_acl_delta(&file, &before, own).unwrap());
        let live = format!("O:{sid}G:{sid}D:P(A;OICI;FA;;;{sid})(A;;FR;;;S-1-15-2-1234)");
        apply_security_descriptor(&file, live.as_bytes()).unwrap();
        assert!(!is_private(&path).unwrap());
        assert!(is_owner_private_with_exact_acl_delta(&file, &before, own).unwrap());
        let other = raw_acl("D:P(A;;FR;;;S-1-15-2-5678)");
        assert!(
            !is_owner_private_with_exact_acl_delta(&file, &before, acl_entries(&other).unwrap()[0])
                .unwrap()
        );
        let extra = format!("{live}(A;;FR;;;WD)");
        apply_security_descriptor(&file, extra.as_bytes()).unwrap();
        assert!(!is_owner_private_with_exact_acl_delta(&file, &before, own).unwrap());
        let public_before = raw_acl("D:P(A;;FA;;;WD)");
        apply_security_descriptor(&file, live.as_bytes()).unwrap();
        assert!(!is_owner_private_with_exact_acl_delta(&file, &public_before, own).unwrap());
        let unprotected = live.replace("D:P", "D:");
        let descriptor = descriptor_from_sddl(&unprotected).unwrap();
        let mut dacl = null_mut();
        let mut present = 0;
        let mut defaulted = 0;
        // SAFETY: test-owned handle and Windows-parsed descriptor. Windows may
        // normalize inheritance on readback, so this test checks the property.
        unsafe {
            assert_ne!(
                GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut dacl, &mut defaulted),
                0
            );
            assert_eq!(
                SetSecurityInfo(
                    file.as_raw_handle(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    dacl,
                    null_mut()
                ),
                0
            );
        }
        assert!(!is_owner_private_with_exact_acl_delta(&file, &before, own).unwrap());
    }

    #[test]
    fn exact_acl_delta_rejects_malformed_retained_acl_without_native_pointer_casts() {
        let good = raw_acl("D:P(A;;FA;;;WD)");
        for length in 0..good.len() {
            assert!(acl_entries(&good[..length]).is_none());
        }
        let mut wrong = good.clone();
        wrong[10] = 255;
        wrong[11] = 255;
        assert!(acl_entries(&wrong).is_none());
        let mut extra = good;
        extra.push(1);
        assert!(acl_entries(&extra).is_none());
    }

    #[test]
    fn descriptor_capacity_is_not_interpreted_as_sddl_string_length() {
        let sid = current_user_sid().unwrap();
        let text = format!("O:{sid}G:{sid}D:P(A;OICI;FR;;;WD)(A;OICI;FA;;;{sid})");
        let descriptor = descriptor_from_sddl(&text).unwrap();
        let captured = descriptor_bytes(descriptor.0).unwrap();
        assert!(!captured.contains(&0));
        assert_eq!(captured, text.as_bytes());
    }

    #[test]
    fn process_user_sid_matches_the_native_identity_command() {
        let sid = current_user_sid().unwrap();
        assert_eq!(sid, current_user_sid().unwrap());
        assert!(sid.starts_with("S-1-"));
        let program = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32/whoami.exe");
        let result = std::process::Command::new(program)
            .args(["/user", "/fo", "csv", "/nh"])
            .output()
            .unwrap();
        assert!(result.status.success());
        // The localized account label can use the OEM encoding; the SID itself
        // is ASCII in every output code page and is compared without decoding it.
        let marker = format!(",\"{sid}\"");
        assert!(
            result
                .stdout
                .windows(marker.len())
                .any(|bytes| bytes == marker.as_bytes())
        );
    }

    #[test]
    fn public_acl_is_preserved_by_inspection_and_restricted_only_explicitly() {
        let parent = tempfile::tempdir().unwrap();
        let public = parent.path().join("public evidence");
        let path = native_path(&public).unwrap();
        let descriptor = descriptor_from_sddl("D:P(A;OICI;FA;;;WD)").unwrap();
        let attributes = attributes(&descriptor);
        // SAFETY: a test-owned path and valid live descriptor are supplied.
        assert_ne!(unsafe { CreateDirectoryW(path.as_ptr(), &attributes) }, 0);
        assert!(!is_private(&public).unwrap());
        assert!(!is_private(&public).unwrap());
        let private = public.join("private child");
        create_directory(&private).unwrap();
        assert!(is_private(&private).unwrap());
        assert!(!is_private(&public).unwrap());
        restrict(&public).unwrap();
        assert!(is_private(&public).unwrap());
    }
}

#[cfg(test)]
mod security_tests {
    use super::*;
    fn public_parent(path: &Path) {
        let descriptor = descriptor_from_sddl("D:P(A;OICI;FA;;;WD)").unwrap();
        let attributes = attributes(&descriptor);
        let path = native_path(path).unwrap();
        // SAFETY: test-owned absent path and a live Windows-parsed descriptor.
        assert_ne!(unsafe { CreateDirectoryW(path.as_ptr(), &attributes) }, 0);
    }
    fn retain(label: &str, entries: &[(&str, Vec<u8>)]) {
        if let Some(parent) = std::env::var_os("LOCAL_AI_NATIVE_SECURITY_EVIDENCE_ROOT") {
            let id = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::path::PathBuf::from(parent).join(format!(
                "native-security-{label}-{}-{id}",
                std::process::id()
            ));
            create_directory(&path).unwrap();
            for (name, bytes) in entries {
                std::fs::write(path.join(name), bytes).unwrap();
            }
            std::fs::write(path.join("scope.txt"),b"Actual native security file/directory component; synthetic local objects only; no model or installed state changes. Owner/group/DACL and inheritance/protection only; no SACL privilege or SACL preservation claim.").unwrap();
            eprintln!("Retained native security proof: {}", path.display());
        }
    }
    #[test]
    fn opaque_security_roundtrip_preserves_file_and_directory_owner_group_and_dacl() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("source");
        let staged = root.path().join("stage");
        public_parent(&source);
        create_directory(&staged).unwrap();
        let parent_bytes =
            capture_security_descriptor(&open_security_file(&source, false).unwrap()).unwrap();
        apply_security_descriptor(&open_security_file(&staged, true).unwrap(), &parent_bytes)
            .unwrap();
        let mut proofs = vec![("root.sddl", parent_bytes)];
        for directory in [false, true] {
            let name = if directory { "folder" } else { "file.txt" };
            let old = source.join(name);
            let new = staged.join(name);
            if directory {
                std::fs::create_dir(&old).unwrap();
                create_directory(&new).unwrap();
            } else {
                std::fs::write(&old, b"original").unwrap();
                create_file(&new, false).unwrap();
            }
            let old = open_security_file(&old, false).unwrap();
            let target = open_security_file(&new, true).unwrap();
            let identity = crate::filesystem::file_state(&target).unwrap();
            let descriptor = capture_security_descriptor(&old).unwrap();
            apply_security_descriptor(&target, &descriptor).unwrap();
            let actual = capture_security_descriptor(&target).unwrap();
            assert_eq!(actual, descriptor);
            let after = crate::filesystem::file_state(&target).unwrap();
            assert_eq!(
                (identity.device, identity.inode),
                (after.device, after.inode)
            );
            proofs.push((
                if directory {
                    "directory.sddl"
                } else {
                    "file.sddl"
                },
                actual,
            ));
        }
        assert_eq!(std::fs::read(source.join("file.txt")).unwrap(), b"original");
        retain("roundtrip", &proofs);
    }
    #[test]
    fn captured_auto_inherited_descriptors_restore_exactly_for_staged_parents_and_children() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("source-modern");
        let staged = root.path().join("stage-modern");
        public_parent(&source);
        create_directory(&staged).unwrap();
        let source_handle = open_security_file(&source, true).unwrap();
        let legacy = capture_security_descriptor(&source_handle).unwrap();
        let descriptor = descriptor_from_sddl(std::str::from_utf8(&legacy).unwrap()).unwrap();
        let mut dacl = null_mut();
        let mut present = 0;
        let mut defaulted = 0;
        // SAFETY: synthetic owned source and live parsed descriptor; establish
        // real Windows current-model inheritance, then CAPTURE its oracle.
        assert_ne!(
            unsafe {
                GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut dacl, &mut defaulted)
            },
            0
        );
        assert_eq!(
            unsafe {
                SetSecurityInfo(
                    source_handle.as_raw_handle(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    dacl,
                    null_mut(),
                )
            },
            0
        );
        let expected = capture_security_descriptor(&source_handle).unwrap();
        assert!(std::str::from_utf8(&expected).unwrap().contains("D:PAI"));
        apply_security_descriptor(&open_security_file(&staged, true).unwrap(), &expected).unwrap();
        assert_eq!(
            capture_security_descriptor(&open_security_file(&staged, false).unwrap()).unwrap(),
            expected
        );
        let mut proofs = vec![
            ("legacy-source.sddl", legacy),
            ("modern-root.sddl", expected),
        ];
        for directory in [false, true] {
            let name = if directory { "child-dir" } else { "child-file" };
            let old = source.join(name);
            let new = staged.join(name);
            if directory {
                std::fs::create_dir(&old).unwrap();
                create_directory(&new).unwrap();
            } else {
                std::fs::write(&old, b"original").unwrap();
                create_file(&new, false).unwrap();
            }
            let expected =
                capture_security_descriptor(&open_security_file(&old, false).unwrap()).unwrap();
            assert!(
                std::str::from_utf8(&expected)
                    .unwrap()
                    .split_once("D:")
                    .unwrap()
                    .1
                    .contains("AI")
            );
            apply_security_descriptor(&open_security_file(&new, true).unwrap(), &expected).unwrap();
            assert_eq!(
                capture_security_descriptor(&open_security_file(&new, false).unwrap()).unwrap(),
                expected
            );
            proofs.push((
                if directory {
                    "modern-child-dir.sddl"
                } else {
                    "modern-child-file.sddl"
                },
                expected,
            ));
        }
        retain("modern-inheritance-roundtrip", &proofs);
    }
    #[test]
    fn native_inheriting_creation_matches_normal_windows_file_and_directory_creation() {
        let root = tempfile::tempdir().unwrap();
        let parent = root.path().join("parent");
        public_parent(&parent);
        let parent_root = crate::filesystem::Root::open(&parent).unwrap();
        let mut proofs = Vec::new();
        for directory in [false, true] {
            let normal = parent.join(if directory {
                "normal-dir"
            } else {
                "normal-file"
            });
            if directory {
                std::fs::create_dir(&normal).unwrap();
            } else {
                std::fs::write(&normal, b"normal").unwrap();
            }
            let expected =
                capture_security_descriptor(&open_security_file(&normal, false).unwrap()).unwrap();
            let child = create_inheriting_child(
                &parent_root,
                if directory {
                    "native-dir"
                } else {
                    "native-file"
                },
                directory,
            )
            .unwrap();
            let actual = capture_security_descriptor(&child).unwrap();
            assert_eq!(actual, expected);
            assert!(
                create_inheriting_child(
                    &parent_root,
                    if directory {
                        "native-dir"
                    } else {
                        "native-file"
                    },
                    directory
                )
                .is_err()
            );
            proofs.push((
                if directory {
                    "inherited-directory.sddl"
                } else {
                    "inherited-file.sddl"
                },
                actual,
            ));
        }
        retain("inheritance", &proofs);
    }
    #[test]
    fn malformed_or_incomplete_security_bytes_have_no_mutation() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("target");
        std::fs::write(&path, b"untouched").unwrap();
        let file = open_security_file(&path, true).unwrap();
        let before = capture_security_descriptor(&file).unwrap();
        for bytes in [
            &b"not-sddl"[..],
            &b"D:P(A;;FA;;;WD)"[..],
            &b"O:SY\0G:SY"[..],
            &[255u8][..],
        ] {
            assert!(apply_security_descriptor(&file, bytes).is_err());
            assert_eq!(capture_security_descriptor(&file).unwrap(), before);
        }
        assert_eq!(std::fs::read(&path).unwrap(), b"untouched");
        retain("invalid", &[("unchanged.sddl", before)]);
    }
}
