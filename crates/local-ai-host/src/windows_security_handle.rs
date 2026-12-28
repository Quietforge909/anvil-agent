//! Exact owned security handles for native grant custody. No process is located
//! by name and no file is authorized merely by its pathname.
use std::{
    fs::{File, OpenOptions},
    io,
    mem::size_of,
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    process::Child,
    ptr::null_mut,
};
use windows_sys::Win32::{
    Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle, FILETIME},
    System::Threading::{
        GetCurrentProcess, GetExitCodeProcess, GetProcessTimes, OpenProcess,
        PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    },
};

/// Elevated tokens can default new SQLite sidecars to the Administrators group.
/// Keep privileges intact, but make files created by this host belong to its
/// actual user, matching the existing private-state ownership contract.
pub fn use_current_user_default_owner() -> io::Result<()> {
    use windows_sys::Win32::{
        Security::{GetTokenInformation, SetTokenInformation, TokenOwner, TokenUser,
            TOKEN_ADJUST_DEFAULT, TOKEN_OWNER, TOKEN_QUERY, TOKEN_USER},
        System::Threading::OpenProcessToken,
    };
    let mut raw = null_mut();
    // SAFETY: output points to a live handle slot; this is our own process token.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_DEFAULT, &mut raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful OpenProcessToken returned an owned handle.
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut needed = 0;
    // SAFETY: the zero-length probe only writes the required buffer size.
    unsafe { GetTokenInformation(token.as_raw_handle(), TokenUser, null_mut(), 0, &mut needed) };
    if needed == 0 { return Err(io::Error::last_os_error()); }
    let mut buffer = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
    // SAFETY: the aligned buffer has at least the required number of bytes.
    if unsafe { GetTokenInformation(token.as_raw_handle(), TokenUser, buffer.as_mut_ptr().cast(), needed, &mut needed) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful query populated TOKEN_USER and its contained SID.
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    let owner = TOKEN_OWNER { Owner: user.User.Sid };
    // SAFETY: owner and its SID remain live; only this token's default owner changes.
    if unsafe { SetTokenInformation(token.as_raw_handle(), TokenOwner, std::ptr::from_ref(&owner).cast(), size_of::<TOKEN_OWNER>() as u32) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
/// An exact local-user DOS name, not a filesystem copy or drive-letter claim.
/// Rust retains the intent/receipt and calls remove only after grant settlement.
pub struct ProjectDosAlias { name:String,target:String,path:std::path::PathBuf }
pub fn query_dos_alias(name:&str)->io::Result<Option<Vec<String>>> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
    let name:Vec<u16>=std::ffi::OsStr::new(name).encode_wide().chain(Some(0)).collect();
    let mut buffer=vec![0u16;65536];
    // SAFETY: name is terminated and the writable buffer matches its capacity.
    let count=unsafe{QueryDosDeviceW(name.as_ptr(),buffer.as_mut_ptr(),buffer.len() as u32)};
    if count==0 {let error=io::Error::last_os_error();return if matches!(error.raw_os_error(),Some(2|3)){Ok(None)}else{Err(error)}}
    let mut values=Vec::new();for part in buffer[..count as usize].split(|unit|*unit==0).filter(|part|!part.is_empty()) {
        values.push(String::from_utf16(part).map_err(|_|io::Error::other("Invalid DOS mapping text"))?);
    }
    Ok(Some(values))
}
impl ProjectDosAlias {
    pub fn target_for(project:&Path)->io::Result<String>{
        let path=project.canonicalize()?;
        let value=path.to_str().ok_or_else(||io::Error::other("Project alias requires a valid Unicode path"))?.trim_end_matches('\\');
        if let Some(value)=value.strip_prefix("\\\\?\\UNC\\"){Ok(format!("\\??\\UNC\\{value}"))}
        else if let Some(value)=value.strip_prefix("\\\\?\\"){Ok(format!("\\??\\{value}"))}
        else if let Some(value)=value.strip_prefix("\\\\"){Ok(format!("\\??\\UNC\\{value}"))}
        else{Ok(format!("\\??\\{value}"))}
    }
    pub fn create(name:&str,project:&Path,adopt_retained:bool)->io::Result<Self>{
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::DefineDosDeviceW;
        if crate::private_fs::current_user_sid()?=="S-1-5-18" {return Err(io::Error::other("Project aliases require the regular user's local DOS namespace"))}
        let suffix=name.strip_prefix("LocalAI.Project.").ok_or_else(||io::Error::other("Invalid project DOS name"))?;
        if suffix.len()!=64 || !suffix.bytes().all(|b|b.is_ascii_hexdigit()){return Err(io::Error::other("Invalid project alias scope identity"))}
        let target=Self::target_for(project)?;
        let current=query_dos_alias(name)?;
        if let Some(current)=current {
            if !adopt_retained || current!=[target.clone()]{return Err(io::Error::new(io::ErrorKind::AlreadyExists,"Project alias has a different or unproven owner"))}
        }else{
            let wide_name:Vec<u16>=std::ffi::OsStr::new(name).encode_wide().chain(Some(0)).collect();
            let wide_target:Vec<u16>=std::ffi::OsStr::new(&target).encode_wide().chain(Some(0)).collect();
            // SAFETY: terminated validated name/target remain live. RAW_TARGET
            // and NO_BROADCAST create only this regular user's local mapping.
            if unsafe{DefineDosDeviceW(9,wide_name.as_ptr(),wide_target.as_ptr())}==0{return Err(io::Error::last_os_error())}
        }
        if query_dos_alias(name)?.as_deref()!=Some(std::slice::from_ref(&target)){return Err(io::Error::other("Project alias readback changed"))}
        let path=std::path::PathBuf::from(format!("\\\\.\\{name}\\"));
        let expected=crate::filesystem::Root::open(project)?.identity()?;
        let actual=crate::filesystem::Root::open(&path)?.identity()?;
        if expected.device!=actual.device || expected.inode!=actual.inode{return Err(io::Error::other("Project alias filesystem identity mismatch"))}
        Ok(Self{name:name.into(),target,path})
    }
    pub fn path(&self)->&Path{&self.path}
    pub fn name(&self)->&str{&self.name}
    pub fn target(&self)->&str{&self.target}
    pub fn remove(&self)->io::Result<()> {
        Self::remove_retained(&self.name,&self.target)
    }
    pub fn remove_retained(name_value:&str,target_value:&str)->io::Result<()> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::DefineDosDeviceW;
        if crate::private_fs::current_user_sid()?=="S-1-5-18"{return Err(io::Error::other("Retained project aliases belong to the regular user's namespace"))}
        let suffix=name_value.strip_prefix("LocalAI.Project.").ok_or_else(||io::Error::other("Invalid retained project alias name"))?;
        if suffix.len()!=64 || !suffix.bytes().all(|b|b.is_ascii_hexdigit()){return Err(io::Error::other("Invalid retained alias scope identity"))}
        if query_dos_alias(name_value)?.is_none_or(|values|!values.iter().any(|value|value==target_value)){return Ok(())}
        let name:Vec<u16>=std::ffi::OsStr::new(name_value).encode_wide().chain(Some(0)).collect();
        let target:Vec<u16>=std::ffi::OsStr::new(target_value).encode_wide().chain(Some(0)).collect();
        // SAFETY: exact retained target/name are terminated. EXACT_MATCH removal
        // cannot pop or replace another owner's mapping, and no broadcast occurs.
        if unsafe{DefineDosDeviceW(15,name.as_ptr(),target.as_ptr())}==0{return Err(io::Error::last_os_error())}
        if query_dos_alias(name_value)?.is_some_and(|values|values.iter().any(|value|value==target_value)){return Err(io::Error::other("Owned project alias survived exact cleanup"))}
        Ok(())
    }
}
pub fn delete_pending(file: &File) -> io::Result<bool> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_STANDARD_INFO, FileStandardInfo, GetFileInformationByHandleEx,
    };
    // SAFETY: FILE_STANDARD_INFO is an output POD buffer; zero initializes it.
    let mut info: FILE_STANDARD_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: The file is live and the output buffer has the API's exact size.
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileStandardInfo,
            (&mut info as *mut FILE_STANDARD_INFO).cast(),
            size_of::<FILE_STANDARD_INFO>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(info.DeletePending)
}
pub fn open_shared(path: &Path) -> io::Result<File> {
    let _parent = crate::filesystem::Root::open(
        path.parent()
            .ok_or_else(|| io::Error::other("Security file parent missing"))?,
    )?;
    let file = OpenOptions::new()
        .access_mode(0x20000 | 0x40000 | 0x80)
        .share_mode(7)
        .custom_flags(0x02000000 | 0x00200000)
        .open(path)?;
    let info = file.metadata()?;
    if info.file_attributes() & 0x400 != 0 || crate::filesystem::file_state(&file)?.links != 1 {
        return Err(io::Error::other("Grant custody rejected linked object"));
    }
    Ok(file)
}
pub fn duplicate_to_child(file: &File, child: &Child) -> io::Result<u64> {
    let mut target = null_mut();
    // SAFETY: Both live handles are owned by this caller. The API creates only
    // a non-inherited duplicate in that exact newly created child process.
    if unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            file.as_raw_handle(),
            child.as_raw_handle(),
            &mut target,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(target as usize as u64)
}
fn birth(handle: *mut std::ffi::c_void) -> io::Result<u64> {
    let mut created = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut exited = created;
    let mut kernel = created;
    let mut user = created;
    // SAFETY: Callers pass a live owned or current-process pseudo handle; all
    // four FILETIME output buffers remain valid throughout the call.
    if unsafe { GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(((created.dwHighDateTime as u64) << 32) | created.dwLowDateTime as u64)
}
pub fn current_birth() -> io::Result<u64> {
    // SAFETY: No pointers are passed and the returned current-process handle is
    // a borrowed pseudo handle, never closed or transferred by this function.
    birth(unsafe { GetCurrentProcess() })
}
pub fn child_birth(child: &Child) -> io::Result<u64> {
    birth(child.as_raw_handle())
}
pub fn matches_process(pid: u32, created: u64, executable: &Path) -> io::Result<bool> {
    // SAFETY: Open only a query handle. PID alone never authorizes an effect;
    // birth, image and exit state below must all match the retained receipt.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw.is_null() {
        let e = io::Error::last_os_error();
        return if e.raw_os_error() == Some(87) {
            Ok(false)
        } else {
            Err(e)
        };
    }
    // SAFETY: OpenProcess returned this new non-null owned handle.
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    if birth(handle.as_raw_handle())? != created {
        return Ok(false);
    }
    let mut exit = 0;
    // SAFETY: The process handle is live and exit points to a writable DWORD.
    if unsafe { GetExitCodeProcess(handle.as_raw_handle(), &mut exit) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if exit != 259 {
        return Ok(false);
    }
    let mut path = vec![0u16; 32768];
    let mut len = path.len() as u32;
    // SAFETY: The writable UTF-16 buffer matches the supplied capacity and the
    // query-only process handle remains owned until after canonical readback.
    if unsafe { QueryFullProcessImageNameW(handle.as_raw_handle(), 0, path.as_mut_ptr(), &mut len) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }
    let observed = std::path::PathBuf::from(
        String::from_utf16(&path[..len as usize])
            .map_err(|_| io::Error::other("Invalid process image identity"))?,
    );
    Ok(observed.canonicalize()? == executable.canonicalize()?)
}
