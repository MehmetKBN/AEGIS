#![allow(unsafe_code)]

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL, WIN32_ERROR};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};
use windows::Win32::Security::{
    GetSecurityDescriptorDacl, GetTokenInformation, TokenUser, ACL, DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PROTECTED_DACL_SECURITY_INFORMATION, TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use zeroize::Zeroizing;

const AEGIS_DPAPI_ENTROPY: &[u8] = b"AEGIS-LAN::MASTER-VAULT-ENTROPY-V1::WINDOWS-X64";
const MAX_WRAPPED_BLOB_BYTES: usize = 16_384;
pub const MASTER_KEY_BYTES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DpapiError {
    InvalidBlobSize,
    ProtectFailed,
    UnprotectFailed,
    AclRestrictionFailed,
}

struct ZeroizingWin32BufferGuard {
    ptr: *mut u8,
    len: usize,
}

impl Drop for ZeroizingWin32BufferGuard {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            for offset in 0..self.len {
                unsafe {
                    std::ptr::write_volatile(self.ptr.add(offset), 0u8);
                }
            }
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.ptr.cast::<c_void>())));
            }
        }
    }
}

struct Win32HandleGuard(HANDLE);

impl Drop for Win32HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct LocalAllocPtrGuard(*mut c_void);

impl Drop for LocalAllocPtrGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.0)));
            }
        }
    }
}

pub fn protect_master_key_bytes(
    plaintext_key: &[u8; MASTER_KEY_BYTES],
) -> Result<Vec<u8>, DpapiError> {
    let mut key_copy = Zeroizing::new(*plaintext_key);
    let mut entropy_copy = AEGIS_DPAPI_ENTROPY.to_vec();

    let input_blob = CRYPT_INTEGER_BLOB {
        cbData: MASTER_KEY_BYTES as u32,
        pbData: key_copy.as_mut_ptr(),
    };

    let entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: entropy_copy.len() as u32,
        pbData: entropy_copy.as_mut_ptr(),
    };

    let mut output_blob = CRYPT_INTEGER_BLOB::default();

    let protect_res = unsafe {
        CryptProtectData(
            &input_blob,
            PCWSTR::null(),
            Some(&entropy_blob),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output_blob,
        )
    };

    if protect_res.is_err() || output_blob.pbData.is_null() {
        return Err(DpapiError::ProtectFailed);
    }

    let out_len = output_blob.cbData as usize;
    let _buffer_guard = ZeroizingWin32BufferGuard {
        ptr: output_blob.pbData,
        len: out_len,
    };

    if out_len == 0 || out_len > MAX_WRAPPED_BLOB_BYTES {
        return Err(DpapiError::InvalidBlobSize);
    }

    let wrapped = unsafe { std::slice::from_raw_parts(output_blob.pbData, out_len) }.to_vec();
    Ok(wrapped)
}

pub fn unprotect_master_key_bytes(
    wrapped_blob: &[u8],
) -> Result<Zeroizing<[u8; MASTER_KEY_BYTES]>, DpapiError> {
    if wrapped_blob.is_empty() || wrapped_blob.len() > MAX_WRAPPED_BLOB_BYTES {
        return Err(DpapiError::InvalidBlobSize);
    }

    let mut input_copy = wrapped_blob.to_vec();
    let mut entropy_copy = AEGIS_DPAPI_ENTROPY.to_vec();

    let input_blob = CRYPT_INTEGER_BLOB {
        cbData: input_copy.len() as u32,
        pbData: input_copy.as_mut_ptr(),
    };

    let entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: entropy_copy.len() as u32,
        pbData: entropy_copy.as_mut_ptr(),
    };

    let mut output_blob = CRYPT_INTEGER_BLOB::default();

    let unprotect_res = unsafe {
        CryptUnprotectData(
            &input_blob,
            None,
            Some(&entropy_blob),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output_blob,
        )
    };

    if unprotect_res.is_err() || output_blob.pbData.is_null() {
        return Err(DpapiError::UnprotectFailed);
    }

    let out_len = output_blob.cbData as usize;
    let _buffer_guard = ZeroizingWin32BufferGuard {
        ptr: output_blob.pbData,
        len: out_len,
    };

    if out_len != MASTER_KEY_BYTES {
        return Err(DpapiError::InvalidBlobSize);
    }

    let mut key = Zeroizing::new([0u8; MASTER_KEY_BYTES]);
    let raw_slice = unsafe { std::slice::from_raw_parts(output_blob.pbData, MASTER_KEY_BYTES) };
    key.copy_from_slice(raw_slice);

    Ok(key)
}

pub fn protect_arbitrary_dpapi_blob(
    plaintext: &[u8],
    domain_entropy: &[u8],
) -> Result<Vec<u8>, DpapiError> {
    if plaintext.is_empty() || plaintext.len() > MAX_WRAPPED_BLOB_BYTES || domain_entropy.is_empty()
    {
        return Err(DpapiError::InvalidBlobSize);
    }

    let mut plain_copy = Zeroizing::new(plaintext.to_vec());
    let mut entropy_copy = domain_entropy.to_vec();

    let input_blob = CRYPT_INTEGER_BLOB {
        cbData: plain_copy.len() as u32,
        pbData: plain_copy.as_mut_ptr(),
    };
    let entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: entropy_copy.len() as u32,
        pbData: entropy_copy.as_mut_ptr(),
    };
    let mut output_blob = CRYPT_INTEGER_BLOB::default();

    let protect_res = unsafe {
        CryptProtectData(
            &input_blob,
            PCWSTR::null(),
            Some(&entropy_blob),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output_blob,
        )
    };
    if protect_res.is_err() || output_blob.pbData.is_null() {
        return Err(DpapiError::ProtectFailed);
    }

    let out_len = output_blob.cbData as usize;
    let _buffer_guard = ZeroizingWin32BufferGuard {
        ptr: output_blob.pbData,
        len: out_len,
    };

    if out_len == 0 || out_len > MAX_WRAPPED_BLOB_BYTES {
        return Err(DpapiError::InvalidBlobSize);
    }

    Ok(unsafe { std::slice::from_raw_parts(output_blob.pbData, out_len) }.to_vec())
}

pub fn unprotect_arbitrary_dpapi_blob(
    wrapped_blob: &[u8],
    domain_entropy: &[u8],
) -> Result<Zeroizing<Vec<u8>>, DpapiError> {
    if wrapped_blob.is_empty()
        || wrapped_blob.len() > MAX_WRAPPED_BLOB_BYTES
        || domain_entropy.is_empty()
    {
        return Err(DpapiError::InvalidBlobSize);
    }

    let mut input_copy = wrapped_blob.to_vec();
    let mut entropy_copy = domain_entropy.to_vec();

    let input_blob = CRYPT_INTEGER_BLOB {
        cbData: input_copy.len() as u32,
        pbData: input_copy.as_mut_ptr(),
    };
    let entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: entropy_copy.len() as u32,
        pbData: entropy_copy.as_mut_ptr(),
    };
    let mut output_blob = CRYPT_INTEGER_BLOB::default();

    let unprotect_res = unsafe {
        CryptUnprotectData(
            &input_blob,
            None,
            Some(&entropy_blob),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output_blob,
        )
    };
    if unprotect_res.is_err() || output_blob.pbData.is_null() {
        return Err(DpapiError::UnprotectFailed);
    }

    let out_len = output_blob.cbData as usize;
    let _buffer_guard = ZeroizingWin32BufferGuard {
        ptr: output_blob.pbData,
        len: out_len,
    };

    if out_len == 0 || out_len > MAX_WRAPPED_BLOB_BYTES {
        return Err(DpapiError::InvalidBlobSize);
    }

    let plain = unsafe { std::slice::from_raw_parts(output_blob.pbData, out_len) }.to_vec();
    Ok(Zeroizing::new(plain))
}

fn current_user_sid_string() -> Option<String> {
    let mut token_handle = HANDLE::default();
    let open_ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_handle) };
    if open_ok.is_err() {
        return None;
    }
    let _token_guard = Win32HandleGuard(token_handle);

    let mut required_bytes = 0u32;
    let _ = unsafe {
        GetTokenInformation(token_handle, TokenUser, None, 0, &mut required_bytes)
    };
    let min_bytes = std::mem::size_of::<TOKEN_USER>() as u32;
    if required_bytes < min_bytes || required_bytes > 4096 {
        return None;
    }

    let word_len = (required_bytes as usize).div_ceil(8);
    let mut aligned_buf = vec![0u64; word_len];
    let byte_cap = (word_len * 8) as u32;
    let mut returned_bytes = 0u32;
    let info_ok = unsafe {
        GetTokenInformation(
            token_handle,
            TokenUser,
            Some(aligned_buf.as_mut_ptr().cast::<c_void>()),
            byte_cap,
            &mut returned_bytes,
        )
    };
    if info_ok.is_err() || returned_bytes < min_bytes {
        return None;
    }

    let token_user = unsafe { &*(aligned_buf.as_ptr().cast::<TOKEN_USER>()) };
    if token_user.User.Sid.is_invalid() {
        return None;
    }

    let mut sid_pwstr = PWSTR::null();
    let sid_ok = unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_pwstr) };
    if sid_ok.is_err() || sid_pwstr.is_null() {
        return None;
    }
    let _sid_guard = LocalAllocPtrGuard(sid_pwstr.0.cast::<c_void>());

    unsafe { sid_pwstr.to_string().ok() }
}

pub fn restrict_path_to_current_user(target_path: &Path) -> Result<(), DpapiError> {
    let Some(user_sid) = current_user_sid_string() else {
        return Err(DpapiError::AclRestrictionFailed);
    };

    let sddl = format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user_sid})");
    let wide_sddl: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();

    let mut sec_desc = PSECURITY_DESCRIPTOR::default();
    let sddl_res = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(wide_sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut sec_desc,
            None,
        )
    };
    if sddl_res.is_err() || sec_desc.0.is_null() {
        return Err(DpapiError::AclRestrictionFailed);
    }
    let _sd_guard = LocalAllocPtrGuard(sec_desc.0);

    let mut dacl_present = windows::core::BOOL::default();
    let mut dacl_defaulted = windows::core::BOOL::default();
    let mut dacl_ptr: *mut ACL = std::ptr::null_mut();

    let dacl_res = unsafe {
        GetSecurityDescriptorDacl(
            sec_desc,
            &mut dacl_present,
            &mut dacl_ptr,
            &mut dacl_defaulted,
        )
    };
    if dacl_res.is_err() || !dacl_present.as_bool() || dacl_ptr.is_null() {
        return Err(DpapiError::AclRestrictionFailed);
    }

    let mut wide_path: Vec<u16> = target_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let set_status = unsafe {
        SetNamedSecurityInfoW(
            PCWSTR(wide_path.as_mut_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(dacl_ptr.cast_const()),
            None,
        )
    };

    if set_status != WIN32_ERROR(0) {
        return Err(DpapiError::AclRestrictionFailed);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroize;

    #[test]
    fn dpapi_wrap_unwrap_roundtrip_and_zeroize_verification() {
        let mut original = [0u8; MASTER_KEY_BYTES];
        let fill_res = getrandom::fill(&mut original);
        assert!(fill_res.is_ok());

        let wrapped_res = protect_master_key_bytes(&original);
        assert!(wrapped_res.is_ok());
        let wrapped = wrapped_res.unwrap_or_default();
        assert!(wrapped.len() > MASTER_KEY_BYTES);
        assert!(!wrapped.windows(16).any(|window| window == &original[..16]));

        let unwrapped_res = unprotect_master_key_bytes(&wrapped);
        assert!(unwrapped_res.is_ok());
        let mut unwrapped = unwrapped_res.unwrap_or_else(|_| Zeroizing::new([0u8; MASTER_KEY_BYTES]));
        assert_eq!(&*unwrapped, &original);

        unwrapped.zeroize();
        assert_eq!(&*unwrapped, &[0u8; MASTER_KEY_BYTES]);

        let mut tampered = wrapped.clone();
        let last_idx = tampered.len() - 1;
        tampered[last_idx] ^= 0xFF;
        assert!(unprotect_master_key_bytes(&tampered).is_err());
    }
}
