//! Decode the retained native command bytes using the worker's explicit codepage.
use std::io;
use windows_sys::Win32::Globalization::MultiByteToWideChar;

/// The same native system directory used by the bounded Windows worker. Do not
/// select the inference host's shell or trust a command's modified environment.
pub fn system_directory() -> io::Result<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
    let mut buffer = vec![0u16; 32_768];
    // SAFETY: The writable buffer has the supplied length and remains live.
    let size = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
    if size == 0 {
        return Err(io::Error::last_os_error());
    }
    if usize::try_from(size).map_err(io::Error::other)? >= buffer.len() {
        return Err(io::Error::other(
            "Native system directory exceeds its bound",
        ));
    }
    Ok(std::ffi::OsString::from_wide(&buffer[..size as usize]).into())
}

pub fn decode(bytes: &[u8], codepage: u32) -> io::Result<String> {
    if codepage == 65_001 {
        return Ok(String::from_utf8_lossy(bytes).into_owned());
    }
    if bytes.is_empty() {
        return Ok(String::new());
    }
    let length = i32::try_from(bytes.len()).map_err(io::Error::other)?;
    // SAFETY: The immutable byte buffer remains valid; null requests the size.
    let required = unsafe {
        MultiByteToWideChar(codepage, 0, bytes.as_ptr(), length, std::ptr::null_mut(), 0)
    };
    if required == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut wide = vec![0u16; usize::try_from(required).map_err(io::Error::other)?];
    // SAFETY: The allocated output has the exact size returned for this input.
    let written = unsafe {
        MultiByteToWideChar(
            codepage,
            0,
            bytes.as_ptr(),
            length,
            wide.as_mut_ptr(),
            required,
        )
    };
    if written != required {
        return Err(io::Error::last_os_error());
    }
    Ok(String::from_utf16_lossy(&wide))
}

#[cfg(test)]
mod tests {
    #[test]
    fn explicit_utf8_and_oem_codepages_preserve_text() {
        assert_eq!(super::decode("café".as_bytes(), 65_001).unwrap(), "café");
        assert_eq!(
            super::decode(&[b'c', b'a', b'f', 0x82], 437).unwrap(),
            "café"
        );
        assert!(super::decode(b"x", u32::MAX).is_err());
    }
}
