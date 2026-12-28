//! Actual boot identity for worker reconciliation. Observation only: no
//! privilege, shell, model, registry mutation or approximate wall-clock identity.
use std::io;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BootIdentity {
    source: &'static str,
    identifier: [u8; 16],
}
impl BootIdentity {
    pub fn source(&self) -> &'static str { self.source }
    pub fn identifier(&self) -> &[u8; 16] { &self.identifier }
    /// Versioned, stable evidence bytes. Observation time belongs to the
    /// surrounding receipt; putting it here would invalidate every restart.
    pub fn evidence_bytes(&self) -> Vec<u8> {
        let mut bytes = b"local-ai-host-boot-v1\0".to_vec();
        bytes.extend_from_slice(self.source.as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(&self.identifier);
        bytes
    }
}

#[cfg(target_os = "linux")]
pub fn current_boot_identity() -> io::Result<BootIdentity> {
    use std::io::Read;
    let mut value = String::new();
    std::fs::File::open("/proc/sys/kernel/random/boot_id")?.take(128).read_to_string(&mut value)?;
    Ok(BootIdentity { source:"linux-kernel-boot-id", identifier:parse_uuid(value.trim())? })
}

// System Informer's primary phnt headers define information class90 and this
// native structure: https://github.com/winsiderss/phnt/blob/master/ntexapi.h
// Unsupported native queries return an error; never synthesize a boot identity.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn current_boot_identity() -> io::Result<BootIdentity> {
    #[repr(C)]
    #[derive(Default)]
    struct BootEnvironment { identifier:[u8;16], firmware_type:u32, boot_flags:u64 }
    #[link(name="ntdll")]
    unsafe extern "system" {
        fn NtQuerySystemInformation(class:u32, buffer:*mut std::ffi::c_void, length:u32, returned:*mut u32) -> i32;
    }
    let mut environment = BootEnvironment::default();
    let mut returned = 0_u32;
    let length = u32::try_from(std::mem::size_of::<BootEnvironment>()).map_err(io::Error::other)?;
    // SAFETY: the initialized repr(C) output has the native GUID/u32/u64 ABI,
    // is exclusively borrowed for this synchronous query and has the exact
    // supplied buffer length. Return status/length are checked before use.
    let status = unsafe { NtQuerySystemInformation(90, std::ptr::from_mut(&mut environment).cast(), length, &mut returned) };
    if status < 0 || returned < 16 || returned > length || environment.identifier == [0;16] {
        return Err(io::Error::other(format!("Native boot identity unavailable (NTSTATUS {status:#010x}, bytes {returned})")));
    }
    Ok(BootIdentity {source:"windows-native-boot-guid",identifier:environment.identifier})
}

#[cfg(not(any(windows,target_os="linux")))]
pub fn current_boot_identity() -> io::Result<BootIdentity> {
    Err(io::Error::new(io::ErrorKind::Unsupported,"Native boot identity is not implemented for this OS"))
}

#[cfg(any(target_os="linux",test))]
fn parse_uuid(value:&str) -> io::Result<[u8;16]> {
    if value.len()!=36 { return Err(io::Error::other("Invalid kernel boot identity")); }
    let mut bytes=[0_u8;16];
    let mut count=0_usize;
    let mut high=None;
    for (index,byte) in value.bytes().enumerate() {
        if matches!(index,8|13|18|23) {
            if byte != b'-' { return Err(io::Error::other("Invalid kernel boot identity")); }
            continue;
        }
        let nibble=match byte { b'0'..=b'9'=>byte-b'0',b'a'..=b'f'=>byte-b'a'+10,_=>return Err(io::Error::other("Invalid kernel boot identity")) };
        if let Some(first)=high.take() { bytes[count]=first*16+nibble;count+=1; } else { high=Some(nibble); }
    }
    if count!=16 || high.is_some() || bytes==[0;16] { return Err(io::Error::other("Invalid kernel boot identity")); }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn actual_boot_observation_is_stable_across_threads_without_timestamps() {
        let actual=current_boot_identity().unwrap();
        assert_ne!(actual.identifier(),&[0;16]);
        let child=std::thread::spawn(current_boot_identity).join().unwrap().unwrap();
        assert_eq!(actual,child);
        assert_eq!(actual.evidence_bytes(),child.evidence_bytes());
        assert!(actual.evidence_bytes().starts_with(b"local-ai-host-boot-v1\0"));
    }
    #[test]
    fn kernel_uuid_is_strict_and_rejects_empty_or_malformed_identity() {
        assert!(parse_uuid("d9bb294c-1399-4f16-ae44-085b592f6589").is_ok());
        for value in ["","00000000-0000-0000-0000-000000000000","D9BB294C-1399-4F16-AE44-085B592F6589","d9bb294c01399-4f16-ae44-085b592f6589","d9bb294c-1399-4f16-ae44-085b592f6589x"] {
            assert!(parse_uuid(value).is_err(),"{value}");
        }
    }
}
