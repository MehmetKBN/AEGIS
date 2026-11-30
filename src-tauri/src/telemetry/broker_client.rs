#![allow(unsafe_code)]

use aegis_core::{
    decode_broker_json_payload, encode_broker_frame, BrokerConnectionStatus, BrokerRequest,
    BrokerResponse, IpcError, AEGIS_BROKER_PIPE_NAME, MAX_BROKER_FRAME_BYTES,
};
use std::ffi::c_void;
use std::time::{Duration, Instant};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_IO_PENDING, ERROR_PIPE_BUSY,
    GENERIC_READ, GENERIC_WRITE, HANDLE, HLOCAL, WAIT_OBJECT_0, WIN32_ERROR,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetSecurityInfo, SE_KERNEL_OBJECT,
};
use windows::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, FILE_SHARE_NONE, OPEN_EXISTING,
    SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Pipes::{GetNamedPipeServerProcessId, WaitNamedPipeW};
use windows::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

const PIPE_CLIENT_TIMEOUT_MS: u64 = 2_000;

struct ClientPipeGuard(HANDLE);

impl Drop for ClientPipeGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct LocalFreePtrGuard(*mut c_void);

impl Drop for LocalFreePtrGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.0)));
            }
        }
    }
}

#[derive(Debug)]
pub enum BrokerCallOutcome {
    Connected(BrokerResponse),
    AccessDenied,
    Disconnected,
}

pub fn is_trusted_broker_owner_sid(owner_sid: &str) -> bool {
    let trimmed = owner_sid.trim();
    trimmed == "S-1-5-18" || trimmed == "S-1-5-32-544"
}

fn verify_pipe_server_privileged_ownership(handle: HANDLE) -> bool {
    let mut server_pid = 0u32;
    if unsafe { GetNamedPipeServerProcessId(handle, &mut server_pid) }.is_err()
        || server_pid == 0
        || server_pid == std::process::id()
    {
        return false;
    }

    let mut owner_sid = PSID::default();
    let mut sec_desc = PSECURITY_DESCRIPTOR::default();
    let sec_err = unsafe {
        GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner_sid),
            None,
            None,
            None,
            Some(&mut sec_desc),
        )
    };
    if sec_err != WIN32_ERROR(0) || sec_desc.0.is_null() || owner_sid.is_invalid() {
        if !sec_desc.0.is_null() {
            let _ = LocalFreePtrGuard(sec_desc.0);
        }
        return false;
    }
    let _sd_guard = LocalFreePtrGuard(sec_desc.0);

    let mut sid_pwstr = PWSTR::null();
    if unsafe { ConvertSidToStringSidW(owner_sid, &mut sid_pwstr) }.is_err() || sid_pwstr.is_null()
    {
        return false;
    }
    let _sid_guard = LocalFreePtrGuard(sid_pwstr.0.cast::<c_void>());

    let Ok(sid_str) = (unsafe { sid_pwstr.to_string() }) else {
        return false;
    };

    is_trusted_broker_owner_sid(&sid_str)
}

fn open_broker_pipe_with_short_timeout() -> Result<ClientPipeGuard, BrokerConnectionStatus> {
    let wide_pipe: Vec<u16> = AEGIS_BROKER_PIPE_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    for attempt in 0..2 {
        let open_res = unsafe {
            CreateFileW(
                PCWSTR(wide_pipe.as_ptr()),
                GENERIC_READ.0 | GENERIC_WRITE.0,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                None,
            )
        };

        match open_res {
            Ok(handle) if !handle.is_invalid() && !handle.0.is_null() => {
                let guard = ClientPipeGuard(handle);
                if !verify_pipe_server_privileged_ownership(guard.0) {
                    return Err(BrokerConnectionStatus::AccessDenied);
                }
                return Ok(guard);
            }
            Ok(_) => return Err(BrokerConnectionStatus::Disconnected),
            Err(err) => {
                let win32_code = WIN32_ERROR((err.code().0 as u32) & 0xFFFF);
                if win32_code == ERROR_ACCESS_DENIED {
                    return Err(BrokerConnectionStatus::AccessDenied);
                }
                if win32_code == ERROR_PIPE_BUSY && attempt == 0 {
                    let _ = unsafe { WaitNamedPipeW(PCWSTR(wide_pipe.as_ptr()), 250) };
                    continue;
                }
                return Err(BrokerConnectionStatus::Disconnected);
            }
        }
    }

    Err(BrokerConnectionStatus::Disconnected)
}

fn remaining_wait_ms(deadline: Instant) -> Option<u32> {
    let rem = deadline.checked_duration_since(Instant::now())?;
    let ms = rem.as_millis();
    if ms == 0 {
        None
    } else {
        Some(ms.min(u128::from(PIPE_CLIENT_TIMEOUT_MS)) as u32)
    }
}

fn cancel_and_drain_client_io(handle: HANDLE, overlapped: &OVERLAPPED) {
    unsafe {
        let _ = CancelIoEx(handle, Some(overlapped));
        let mut drained = 0u32;
        let _ = GetOverlappedResult(handle, overlapped, &mut drained, true);
    }
}

fn write_exact_overlapped(handle: HANDLE, bytes: &[u8], deadline: Instant) -> Result<(), ()> {
    let mut offset = 0usize;
    while offset < bytes.len() {
        let wait_ms = remaining_wait_ms(deadline).ok_or(())?;
        let io_event =
            unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.map_err(|_| ())?;
        if io_event.is_invalid() || io_event.0.is_null() {
            return Err(());
        }
        let _ev_guard = ClientPipeGuard(io_event);

        let mut overlapped = OVERLAPPED {
            hEvent: io_event,
            ..Default::default()
        };

        let res =
            unsafe { WriteFile(handle, Some(&bytes[offset..]), None, Some(&mut overlapped)) };
        if res.is_err() {
            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                return Err(());
            }
            if unsafe { WaitForSingleObject(io_event, wait_ms) } != WAIT_OBJECT_0 {
                cancel_and_drain_client_io(handle, &overlapped);
                return Err(());
            }
        }

        let mut written = 0u32;
        if unsafe { GetOverlappedResult(handle, &overlapped, &mut written, false) }.is_err()
            || written == 0
        {
            return Err(());
        }
        offset += written as usize;
    }
    Ok(())
}

fn read_exact_overlapped(handle: HANDLE, target: &mut [u8], deadline: Instant) -> Result<(), ()> {
    let mut offset = 0usize;
    while offset < target.len() {
        let wait_ms = remaining_wait_ms(deadline).ok_or(())?;
        let io_event =
            unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.map_err(|_| ())?;
        if io_event.is_invalid() || io_event.0.is_null() {
            return Err(());
        }
        let _ev_guard = ClientPipeGuard(io_event);

        let mut overlapped = OVERLAPPED {
            hEvent: io_event,
            ..Default::default()
        };

        let res =
            unsafe { ReadFile(handle, Some(&mut target[offset..]), None, Some(&mut overlapped)) };
        if res.is_err() {
            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                return Err(());
            }
            if unsafe { WaitForSingleObject(io_event, wait_ms) } != WAIT_OBJECT_0 {
                cancel_and_drain_client_io(handle, &overlapped);
                return Err(());
            }
        }

        let mut read_count = 0u32;
        if unsafe { GetOverlappedResult(handle, &overlapped, &mut read_count, false) }.is_err()
            || read_count == 0
        {
            return Err(());
        }
        offset += read_count as usize;
    }
    Ok(())
}

pub fn send_broker_request(request: &BrokerRequest) -> BrokerCallOutcome {
    let Ok(framed_req) = encode_broker_frame(request) else {
        return BrokerCallOutcome::Disconnected;
    };

    let pipe = match open_broker_pipe_with_short_timeout() {
        Ok(guard) => guard,
        Err(BrokerConnectionStatus::AccessDenied) => return BrokerCallOutcome::AccessDenied,
        Err(_) => return BrokerCallOutcome::Disconnected,
    };

    let write_deadline = Instant::now() + Duration::from_millis(PIPE_CLIENT_TIMEOUT_MS);
    if write_exact_overlapped(pipe.0, &framed_req, write_deadline).is_err() {
        return BrokerCallOutcome::Disconnected;
    }

    let read_deadline = Instant::now() + Duration::from_millis(PIPE_CLIENT_TIMEOUT_MS);
    let mut len_buf = [0u8; 4];
    if read_exact_overlapped(pipe.0, &mut len_buf, read_deadline).is_err() {
        return BrokerCallOutcome::Disconnected;
    }

    let body_len = u32::from_be_bytes(len_buf) as usize;
    if body_len == 0 || body_len > MAX_BROKER_FRAME_BYTES {
        return BrokerCallOutcome::Disconnected;
    }

    let mut body = vec![0u8; body_len];
    if read_exact_overlapped(pipe.0, &mut body, read_deadline).is_err() {
        return BrokerCallOutcome::Disconnected;
    }

    match decode_broker_json_payload::<BrokerResponse>(&body) {
        Ok(resp) => BrokerCallOutcome::Connected(resp),
        Err(_) => BrokerCallOutcome::Disconnected,
    }
}

pub fn require_broker_response(request: &BrokerRequest) -> Result<BrokerResponse, IpcError> {
    match send_broker_request(request) {
        BrokerCallOutcome::Connected(BrokerResponse::Denied { code }) => {
            Err(IpcError::from_code(code))
        }
        BrokerCallOutcome::Connected(resp) => Ok(resp),
        BrokerCallOutcome::AccessDenied => Err(IpcError::unauthorized_action()),
        BrokerCallOutcome::Disconnected => Err(IpcError::broker_unavailable()),
    }
}

#[cfg(test)]
mod tests {
    use super::is_trusted_broker_owner_sid;

    #[test]
    fn pipe_owner_verifier_accepts_only_local_system_and_builtin_administrators() {
        assert!(is_trusted_broker_owner_sid("S-1-5-18"));
        assert!(is_trusted_broker_owner_sid("S-1-5-32-544"));
        assert!(!is_trusted_broker_owner_sid("S-1-5-21-1000-2000-3000-1001"));
        assert!(!is_trusted_broker_owner_sid("S-1-5-4"));
        assert!(!is_trusted_broker_owner_sid("S-1-1-0"));
    }
}
