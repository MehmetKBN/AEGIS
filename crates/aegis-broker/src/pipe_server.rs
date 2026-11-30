#![allow(unsafe_code)]

use crate::etw_monitor::EtwNetworkMonitor;
use crate::wfp_manager::WfpFirewallManager;
use aegis_core::{
    decode_broker_json_payload, encode_broker_frame, extract_executable_leaf_name,
    normalize_windows_verbatim_path, validate_canonical_local_executable_syntax, BrokerRequest,
    BrokerResponse, AEGIS_BROKER_PIPE_NAME, MAX_BROKER_FRAME_BYTES,
};
use chrono::Utc;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use windows::core::{BOOL, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_BROKEN_PIPE, ERROR_IO_PENDING,
    ERROR_PIPE_CONNECTED, HANDLE, HLOCAL, WAIT_OBJECT_0,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, GetTokenInformation, TokenUser,
    WinBuiltinAdministratorsSid, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY,
    TOKEN_USER,
};
use windows::Win32::Storage::FileSystem::{
    ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Console::{SetConsoleCtrlHandler, CTRL_CLOSE_EVENT, CTRL_C_EVENT};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    NAMED_PIPE_MODE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken};
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_STOP, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_STATUS, SERVICE_STOPPED,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};
use windows::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
    SetEvent, WaitForMultipleObjects, INFINITE, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

const PIPE_IO_TIMEOUT_MS: u64 = 2_000;
const PIPE_DRAIN_WAIT_MS: u32 = 250;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrokerServiceError {
    PipeCreationFailed,
    ServiceDispatchFailed,
}

static GLOBAL_SHUTDOWN_FLAG: AtomicBool = AtomicBool::new(false);
static GLOBAL_SHUTDOWN_EVENT_RAW: OnceLock<usize> = OnceLock::new();
static SERVICE_HANDLE_CELL: OnceLock<usize> = OnceLock::new();

struct PipeHandleGuard(HANDLE);

impl Drop for PipeHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct LocalFreeGuard(*mut c_void);

impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.0)));
            }
        }
    }
}

#[derive(Debug)]
pub struct BrokerRequestDispatcher {
    pub pipe_name: &'static str,
    pub etw_monitor: EtwNetworkMonitor,
    pub wfp_manager: WfpFirewallManager,
}

impl Default for BrokerRequestDispatcher {
    fn default() -> Self {
        Self::new_in_memory()
    }
}

impl BrokerRequestDispatcher {
    pub fn new_in_memory() -> Self {
        Self {
            pipe_name: AEGIS_BROKER_PIPE_NAME,
            etw_monitor: EtwNetworkMonitor::new_inactive(),
            wfp_manager: WfpFirewallManager::new_in_memory(),
        }
    }

    pub fn start_privileged() -> Self {
        Self {
            pipe_name: AEGIS_BROKER_PIPE_NAME,
            etw_monitor: EtwNetworkMonitor::start_realtime(),
            wfp_manager: WfpFirewallManager::initialize_live(),
        }
    }

    pub fn handle_request(&self, request: &BrokerRequest) -> BrokerResponse {
        match request {
            BrokerRequest::PingStatus {} => BrokerResponse::ServiceStatus {
                service_version: env!("CARGO_PKG_VERSION").to_owned(),
                etw_active: self.etw_monitor.is_active(),
                wfp_ready: self.wfp_manager.is_ready(),
                managed_rule_count: self.wfp_manager.managed_rule_count(),
            },
            BrokerRequest::GetTrafficSnapshot {} => {
                let (total_rx_bps, total_tx_bps, processes) = self.etw_monitor.snapshot_counters();
                BrokerResponse::TrafficSnapshot {
                    captured_at_utc: Utc::now().to_rfc3339(),
                    etw_active: self.etw_monitor.is_active(),
                    total_rx_bps,
                    total_tx_bps,
                    processes,
                }
            }
            BrokerRequest::ListManagedWfpRules {} => BrokerResponse::ManagedRules {
                rules: self.wfp_manager.list_managed_rules(),
            },
            BrokerRequest::BlockAppByPath { executable_path } => {
                match self.wfp_manager.block_executable(executable_path) {
                    Ok(rule) => BrokerResponse::RuleApplied { rule },
                    Err(err) => BrokerResponse::Denied { code: err.code },
                }
            }
            BrokerRequest::UnblockAppByRuleId { rule_id } => {
                match self.wfp_manager.unblock_by_rule_id(rule_id) {
                    Ok(removed_id) => BrokerResponse::RuleRemoved {
                        rule_id: removed_id,
                    },
                    Err(err) => BrokerResponse::Denied { code: err.code },
                }
            }
            BrokerRequest::RemoveAllManagedRules {} => {
                match self.wfp_manager.remove_all_managed_rules() {
                    Ok(removed_count) => BrokerResponse::AllRulesRemoved { removed_count },
                    Err(err) => BrokerResponse::Denied { code: err.code },
                }
            }
        }
    }

    pub fn shutdown(&mut self) {
        self.etw_monitor.shutdown();
    }
}

fn extract_token_user_sid(token: HANDLE) -> Option<String> {
    let mut needed = 0u32;
    let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut needed) };
    let min_bytes = std::mem::size_of::<TOKEN_USER>() as u32;
    if needed < min_bytes || needed > 4096 {
        return None;
    }

    let word_len = (needed as usize).div_ceil(8);
    let mut aligned_buf = vec![0u64; word_len];
    let byte_cap = (word_len * 8) as u32;
    let mut returned = 0u32;
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            Some(aligned_buf.as_mut_ptr().cast::<c_void>()),
            byte_cap,
            &mut returned,
        )
    }
    .is_err()
        || returned < min_bytes
    {
        return None;
    }

    let token_user = unsafe { &*(aligned_buf.as_ptr().cast::<TOKEN_USER>()) };
    if token_user.User.Sid.is_invalid() {
        return None;
    }

    let mut sid_str = PWSTR::null();
    if unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_str) }.is_err()
        || sid_str.is_null()
    {
        return None;
    }
    let _sid_guard = LocalFreeGuard(sid_str.0.cast::<c_void>());
    unsafe { sid_str.to_string().ok() }
}

fn current_process_user_sid() -> Option<String> {
    let mut token = HANDLE::default();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
        return None;
    }
    let _token_guard = PipeHandleGuard(token);
    extract_token_user_sid(token)
}

fn active_console_interactive_user_sid() -> Option<String> {
    let session_id = unsafe { WTSGetActiveConsoleSessionId() };
    if session_id == u32::MAX {
        return None;
    }
    let mut user_token = HANDLE::default();
    if unsafe { WTSQueryUserToken(session_id, &mut user_token) }.is_err() {
        return None;
    }
    let _token_guard = PipeHandleGuard(user_token);
    extract_token_user_sid(user_token)
}

fn is_valid_specific_user_sid(sid: &str) -> bool {
    sid.starts_with("S-1-5-21-")
        && sid.len() <= 128
        && sid
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'-' || b == b'S')
}

pub fn resolve_authorized_user_sids() -> Vec<String> {
    let mut sids = Vec::new();
    if let Some(cur) = current_process_user_sid() {
        if is_valid_specific_user_sid(&cur) {
            sids.push(cur);
        }
    }
    if let Some(console_sid) = active_console_interactive_user_sid() {
        if is_valid_specific_user_sid(&console_sid) && !sids.contains(&console_sid) {
            sids.push(console_sid);
        }
    }
    sids
}

fn is_current_process_builtin_admin() -> bool {
    let mut sid_buf = [0u64; 16];
    let mut cb_sid = (sid_buf.len() * 8) as u32;
    let admin_sid = PSID(sid_buf.as_mut_ptr().cast::<c_void>());
    if unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            None,
            Some(admin_sid),
            &mut cb_sid,
        )
    }
    .is_err()
    {
        return false;
    }
    let mut is_member = BOOL::from(false);
    if unsafe { CheckTokenMembership(None, admin_sid, &mut is_member) }.is_err() {
        return false;
    }
    is_member.as_bool()
}

pub fn build_broker_pipe_sddl_for_sids(authorized_sids: &[String]) -> String {
    let mut sddl = String::from("D:P(D;;GA;;;NU)(D;;GA;;;AN)(A;;GA;;;SY)(A;;GA;;;BA)");
    for sid in authorized_sids {
        if is_valid_specific_user_sid(sid) {
            sddl.push_str(&format!("(A;;GRGW;;;{sid})"));
        }
    }
    sddl
}

pub fn build_broker_pipe_sddl() -> String {
    let authorized = resolve_authorized_user_sids();
    build_broker_pipe_sddl_for_sids(&authorized)
}

fn ensure_shutdown_event() -> Result<HANDLE, ()> {
    if let Some(&raw) = GLOBAL_SHUTDOWN_EVENT_RAW.get() {
        return Ok(HANDLE(raw as *mut c_void));
    }
    let created = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.map_err(|_| ())?;
    if created.is_invalid() || created.0.is_null() {
        return Err(());
    }
    match GLOBAL_SHUTDOWN_EVENT_RAW.set(created.0 as usize) {
        Ok(()) => Ok(created),
        Err(_) => {
            let _drop_dup = PipeHandleGuard(created);
            let existing = GLOBAL_SHUTDOWN_EVENT_RAW.get().copied().ok_or(())?;
            Ok(HANDLE(existing as *mut c_void))
        }
    }
}

fn signal_global_shutdown() {
    GLOBAL_SHUTDOWN_FLAG.store(true, Ordering::SeqCst);
    if let Some(&raw) = GLOBAL_SHUTDOWN_EVENT_RAW.get() {
        let ev = HANDLE(raw as *mut c_void);
        if !ev.is_invalid() && !ev.0.is_null() {
            unsafe {
                let _ = SetEvent(ev);
            }
        }
    }
}

fn create_hardened_pipe_instance(
    first_instance: bool,
    authorized_sids: &[String],
) -> Result<PipeHandleGuard, ()> {
    let dacl_sddl = build_broker_pipe_sddl_for_sids(authorized_sids);
    let full_sddl = match current_process_user_sid().as_deref() {
        Some("S-1-5-18") => format!("O:SY{dacl_sddl}"),
        _ if is_current_process_builtin_admin() => format!("O:BA{dacl_sddl}"),
        _ => dacl_sddl,
    };
    let wide_sddl: Vec<u16> = full_sddl.encode_utf16().chain(std::iter::once(0)).collect();

    let mut sec_desc = PSECURITY_DESCRIPTOR::default();
    let sd_res = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(wide_sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut sec_desc,
            None,
        )
    };
    if sd_res.is_err() || sec_desc.0.is_null() {
        return Err(());
    }
    let _sd_guard = LocalFreeGuard(sec_desc.0);

    let sec_attrs = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sec_desc.0,
        bInheritHandle: false.into(),
    };

    let wide_pipe: Vec<u16> = AEGIS_BROKER_PIPE_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first_instance {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    let pipe_mode = NAMED_PIPE_MODE(PIPE_TYPE_BYTE.0 | PIPE_WAIT.0 | PIPE_REJECT_REMOTE_CLIENTS.0);

    let handle = unsafe {
        CreateNamedPipeW(
            PCWSTR(wide_pipe.as_ptr()),
            open_mode,
            pipe_mode,
            4,
            MAX_BROKER_FRAME_BYTES as u32,
            MAX_BROKER_FRAME_BYTES as u32,
            2_000,
            Some(&sec_attrs),
        )
    };

    if handle.is_invalid() || handle.0.is_null() {
        return Err(());
    }

    Ok(PipeHandleGuard(handle))
}

pub fn is_authorized_aegis_client_executable_path(
    raw_client_path: &str,
    broker_exe_dir_lower: Option<&str>,
) -> bool {
    let normalized = normalize_windows_verbatim_path(raw_client_path);
    if validate_canonical_local_executable_syntax(&normalized).is_err() {
        return false;
    }
    if normalized.contains(r"\\") {
        return false;
    }

    let Some(leaf) = extract_executable_leaf_name(&normalized) else {
        return false;
    };
    if !leaf.eq_ignore_ascii_case("aegis-app.exe") {
        return false;
    }

    let lower = normalized.replace('/', r"\").to_ascii_lowercase();
    for forbidden_segment in [
        r"\temp\",
        r"\tmp\",
        r"\downloads\",
        r"\$recycle.bin\",
        r"\users\public\",
    ] {
        if lower.contains(forbidden_segment) {
            return false;
        }
    }

    if let Some(broker_dir) = broker_exe_dir_lower {
        if let Some((client_dir, _)) = lower.rsplit_once('\\') {
            if client_dir == broker_dir {
                return true;
            }
        }
    }

    lower.contains(r":\program files\")
        || lower.contains(r":\program files (x86)\")
        || lower.contains(r"\appdata\local\programs\")
        || lower.contains(r"\appdata\local\aegis")
        || lower.ends_with(r"\target\debug\aegis-app.exe")
        || lower.ends_with(r"\target\release\aegis-app.exe")
}

fn current_broker_exe_dir_lower() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    let parent = exe.parent()?;
    let norm = normalize_windows_verbatim_path(&parent.to_string_lossy());
    Some(
        norm.trim_end_matches(['\\', '/'])
            .replace('/', r"\")
            .to_ascii_lowercase(),
    )
}

fn verify_connected_pipe_client(handle: HANDLE, authorized_sids: &[String]) -> bool {
    let mut client_pid = 0u32;
    if unsafe { GetNamedPipeClientProcessId(handle, &mut client_pid) }.is_err() || client_pid == 0 {
        return false;
    }

    let Ok(proc_handle) =
        (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, client_pid) })
    else {
        return false;
    };
    if proc_handle.is_invalid() || proc_handle.0.is_null() {
        return false;
    }
    let _proc_guard = PipeHandleGuard(proc_handle);

    let mut path_buf = vec![0u16; 1024];
    let mut char_len = path_buf.len() as u32;
    if unsafe {
        QueryFullProcessImageNameW(
            proc_handle,
            PROCESS_NAME_WIN32,
            PWSTR(path_buf.as_mut_ptr()),
            &mut char_len,
        )
    }
    .is_err()
        || char_len == 0
        || (char_len as usize) > path_buf.len()
    {
        return false;
    }

    let client_path = String::from_utf16_lossy(&path_buf[..char_len as usize]);
    let broker_dir = current_broker_exe_dir_lower();
    if !is_authorized_aegis_client_executable_path(&client_path, broker_dir.as_deref()) {
        return false;
    }

    let mut client_token = HANDLE::default();
    if unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &mut client_token) }.is_err() {
        return false;
    }
    let _tok_guard = PipeHandleGuard(client_token);

    let Some(client_sid) = extract_token_user_sid(client_token) else {
        return false;
    };

    if client_sid == "S-1-5-18" || authorized_sids.iter().any(|allowed| allowed == &client_sid) {
        return true;
    }

    let mut admin_sid_buf = [0u64; 16];
    let mut cb_sid = (admin_sid_buf.len() * 8) as u32;
    let admin_sid = PSID(admin_sid_buf.as_mut_ptr().cast::<c_void>());
    if unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            None,
            Some(admin_sid),
            &mut cb_sid,
        )
    }
    .is_ok()
    {
        let mut is_admin = BOOL::from(false);
        if unsafe { CheckTokenMembership(Some(client_token), admin_sid, &mut is_admin) }.is_ok()
            && is_admin.as_bool()
        {
            return true;
        }
    }

    false
}

fn cancel_and_drain_overlapped(handle: HANDLE, overlapped: &OVERLAPPED) {
    unsafe {
        let _ = CancelIoEx(handle, Some(overlapped));
        let mut drained = 0u32;
        let _ = GetOverlappedResult(handle, overlapped, &mut drained, true);
    }
}

fn accept_pipe_client_overlapped(handle: HANDLE, shutdown_event: HANDLE) -> Result<bool, ()> {
    let io_event = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.map_err(|_| ())?;
    if io_event.is_invalid() || io_event.0.is_null() {
        return Err(());
    }
    let _ev_guard = PipeHandleGuard(io_event);

    let mut overlapped = OVERLAPPED {
        hEvent: io_event,
        ..Default::default()
    };

    match unsafe { ConnectNamedPipe(handle, Some(&mut overlapped)) } {
        Ok(()) => return Ok(true),
        Err(_) => {
            let err = unsafe { GetLastError() };
            if err == ERROR_PIPE_CONNECTED {
                return Ok(true);
            }
            if err != ERROR_IO_PENDING {
                return Err(());
            }
        }
    }

    let wait_handles = [io_event, shutdown_event];
    let wait_res = unsafe { WaitForMultipleObjects(&wait_handles, false, INFINITE) };
    if wait_res != WAIT_OBJECT_0 || GLOBAL_SHUTDOWN_FLAG.load(Ordering::SeqCst) {
        cancel_and_drain_overlapped(handle, &overlapped);
        return Ok(false);
    }

    let mut transferred = 0u32;
    if unsafe { GetOverlappedResult(handle, &overlapped, &mut transferred, false) }.is_err() {
        return Err(());
    }

    Ok(true)
}

fn remaining_timeout_ms(deadline: Instant) -> Option<u32> {
    let rem = deadline.checked_duration_since(Instant::now())?;
    let ms = rem.as_millis();
    if ms == 0 {
        None
    } else {
        Some(ms.min(u128::from(PIPE_IO_TIMEOUT_MS)) as u32)
    }
}

fn read_exact_from_pipe_overlapped(
    handle: HANDLE,
    target: &mut [u8],
    deadline: Instant,
    shutdown_event: HANDLE,
) -> Result<(), ()> {
    let mut offset = 0usize;
    while offset < target.len() {
        if GLOBAL_SHUTDOWN_FLAG.load(Ordering::SeqCst) {
            return Err(());
        }
        let wait_ms = remaining_timeout_ms(deadline).ok_or(())?;
        let io_event =
            unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.map_err(|_| ())?;
        if io_event.is_invalid() || io_event.0.is_null() {
            return Err(());
        }
        let _ev_guard = PipeHandleGuard(io_event);

        let mut overlapped = OVERLAPPED {
            hEvent: io_event,
            ..Default::default()
        };

        let read_res =
            unsafe { ReadFile(handle, Some(&mut target[offset..]), None, Some(&mut overlapped)) };
        if read_res.is_err() {
            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                return Err(());
            }
            let wait_handles = [io_event, shutdown_event];
            let wait_res = unsafe { WaitForMultipleObjects(&wait_handles, false, wait_ms) };
            if wait_res != WAIT_OBJECT_0 || GLOBAL_SHUTDOWN_FLAG.load(Ordering::SeqCst) {
                cancel_and_drain_overlapped(handle, &overlapped);
                return Err(());
            }
        }

        let mut bytes_read = 0u32;
        if unsafe { GetOverlappedResult(handle, &overlapped, &mut bytes_read, false) }.is_err()
            || bytes_read == 0
        {
            return Err(());
        }
        offset += bytes_read as usize;
    }
    Ok(())
}

fn write_all_to_pipe_overlapped(
    handle: HANDLE,
    payload: &[u8],
    deadline: Instant,
    shutdown_event: HANDLE,
) -> Result<(), ()> {
    let mut offset = 0usize;
    while offset < payload.len() {
        if GLOBAL_SHUTDOWN_FLAG.load(Ordering::SeqCst) {
            return Err(());
        }
        let wait_ms = remaining_timeout_ms(deadline).ok_or(())?;
        let io_event =
            unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.map_err(|_| ())?;
        if io_event.is_invalid() || io_event.0.is_null() {
            return Err(());
        }
        let _ev_guard = PipeHandleGuard(io_event);

        let mut overlapped = OVERLAPPED {
            hEvent: io_event,
            ..Default::default()
        };

        let write_res =
            unsafe { WriteFile(handle, Some(&payload[offset..]), None, Some(&mut overlapped)) };
        if write_res.is_err() {
            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                return Err(());
            }
            let wait_handles = [io_event, shutdown_event];
            let wait_res = unsafe { WaitForMultipleObjects(&wait_handles, false, wait_ms) };
            if wait_res != WAIT_OBJECT_0 || GLOBAL_SHUTDOWN_FLAG.load(Ordering::SeqCst) {
                cancel_and_drain_overlapped(handle, &overlapped);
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

fn wait_for_client_disconnect_bounded(handle: HANDLE, shutdown_event: HANDLE) {
    let Ok(io_event) = (unsafe { CreateEventW(None, true, false, PCWSTR::null()) }) else {
        return;
    };
    if io_event.is_invalid() || io_event.0.is_null() {
        return;
    }
    let _ev_guard = PipeHandleGuard(io_event);

    let mut probe = [0u8; 1];
    let mut overlapped = OVERLAPPED {
        hEvent: io_event,
        ..Default::default()
    };

    if unsafe { ReadFile(handle, Some(&mut probe), None, Some(&mut overlapped)) }.is_err() {
        let err = unsafe { GetLastError() };
        if err == ERROR_BROKEN_PIPE || err != ERROR_IO_PENDING {
            return;
        }
        let wait_handles = [io_event, shutdown_event];
        let wait_res = unsafe { WaitForMultipleObjects(&wait_handles, false, PIPE_DRAIN_WAIT_MS) };
        if wait_res != WAIT_OBJECT_0 {
            cancel_and_drain_overlapped(handle, &overlapped);
            return;
        }
        let mut dummy = 0u32;
        let _ = unsafe { GetOverlappedResult(handle, &overlapped, &mut dummy, false) };
    }
}

fn serve_single_pipe_connection(
    handle: HANDLE,
    dispatcher: &BrokerRequestDispatcher,
    authorized_sids: &[String],
    shutdown_event: HANDLE,
) {
    if !verify_connected_pipe_client(handle, authorized_sids) {
        return;
    }

    let read_deadline = Instant::now() + Duration::from_millis(PIPE_IO_TIMEOUT_MS);
    let mut len_header = [0u8; 4];
    if read_exact_from_pipe_overlapped(handle, &mut len_header, read_deadline, shutdown_event)
        .is_err()
    {
        return;
    }

    let frame_len = u32::from_be_bytes(len_header) as usize;
    if frame_len == 0 || frame_len > MAX_BROKER_FRAME_BYTES {
        let denied = BrokerResponse::Denied {
            code: aegis_core::IpcErrorCode::InvalidInput,
        };
        if let Ok(framed) = encode_broker_frame(&denied) {
            let write_deadline = Instant::now() + Duration::from_millis(PIPE_IO_TIMEOUT_MS);
            let _ =
                write_all_to_pipe_overlapped(handle, &framed, write_deadline, shutdown_event);
            wait_for_client_disconnect_bounded(handle, shutdown_event);
        }
        return;
    }

    let mut body = vec![0u8; frame_len];
    if read_exact_from_pipe_overlapped(handle, &mut body, read_deadline, shutdown_event).is_err() {
        return;
    }

    let response = match decode_broker_json_payload::<BrokerRequest>(&body) {
        Ok(valid_request) => dispatcher.handle_request(&valid_request),
        Err(err) => BrokerResponse::Denied { code: err.code },
    };

    if let Ok(framed) = encode_broker_frame(&response) {
        let write_deadline = Instant::now() + Duration::from_millis(PIPE_IO_TIMEOUT_MS);
        if write_all_to_pipe_overlapped(handle, &framed, write_deadline, shutdown_event).is_ok() {
            wait_for_client_disconnect_bounded(handle, shutdown_event);
        }
    }
}

unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> BOOL {
    if ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_CLOSE_EVENT {
        signal_global_shutdown();
        return true.into();
    }
    false.into()
}

fn run_pipe_accept_loop() -> Result<(), BrokerServiceError> {
    let shutdown_event =
        ensure_shutdown_event().map_err(|_| BrokerServiceError::PipeCreationFailed)?;
    let mut authorized_sids = resolve_authorized_user_sids();
    let mut current_pipe = create_hardened_pipe_instance(true, &authorized_sids)
        .map_err(|_| BrokerServiceError::PipeCreationFailed)?;

    let mut dispatcher = BrokerRequestDispatcher::start_privileged();

    while !GLOBAL_SHUTDOWN_FLAG.load(Ordering::SeqCst) {
        let connected =
            accept_pipe_client_overlapped(current_pipe.0, shutdown_event).unwrap_or_default();

        if GLOBAL_SHUTDOWN_FLAG.load(Ordering::SeqCst) {
            let _ = unsafe { DisconnectNamedPipe(current_pipe.0) };
            break;
        }

        authorized_sids = resolve_authorized_user_sids();
        let next_pipe = create_hardened_pipe_instance(false, &authorized_sids)
            .map_err(|_| BrokerServiceError::PipeCreationFailed)?;

        if connected {
            serve_single_pipe_connection(
                current_pipe.0,
                &dispatcher,
                &authorized_sids,
                shutdown_event,
            );
            let _ = unsafe { DisconnectNamedPipe(current_pipe.0) };
        }

        current_pipe = next_pipe;
    }

    dispatcher.shutdown();
    Ok(())
}

pub fn run_broker_console_loop() -> Result<(), BrokerServiceError> {
    GLOBAL_SHUTDOWN_FLAG.store(false, Ordering::SeqCst);
    let _ = ensure_shutdown_event();
    let _ = unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), true) };
    run_pipe_accept_loop()
}

unsafe extern "system" fn windows_service_control_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    if control == SERVICE_CONTROL_STOP {
        signal_global_shutdown();
    }
    0
}

unsafe extern "system" fn windows_service_main(_argc: u32, _argv: *mut PWSTR) {
    let svc_name: Vec<u16> = "AegisLanBroker"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let Ok(status_handle) = (unsafe {
        RegisterServiceCtrlHandlerExW(
            PCWSTR(svc_name.as_ptr()),
            Some(windows_service_control_handler),
            None,
        )
    }) else {
        return;
    };

    let _ = SERVICE_HANDLE_CELL.set(status_handle.0 as usize);

    let running_status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: SERVICE_RUNNING,
        dwControlsAccepted: SERVICE_ACCEPT_STOP,
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 0,
    };
    let _ = unsafe { SetServiceStatus(status_handle, &running_status) };

    let _ = run_pipe_accept_loop();

    let stopped_status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: SERVICE_STOPPED,
        dwControlsAccepted: 0,
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 0,
    };
    let _ = unsafe { SetServiceStatus(status_handle, &stopped_status) };
}

pub fn run_broker_windows_service() -> Result<(), BrokerServiceError> {
    GLOBAL_SHUTDOWN_FLAG.store(false, Ordering::SeqCst);
    let _ = ensure_shutdown_event();
    let mut svc_name: Vec<u16> = "AegisLanBroker"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(svc_name.as_mut_ptr()),
            lpServiceProc: Some(windows_service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR::null(),
            lpServiceProc: None,
        },
    ];

    unsafe {
        StartServiceCtrlDispatcherW(table.as_ptr())
            .map_err(|_| BrokerServiceError::ServiceDispatchFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        build_broker_pipe_sddl, build_broker_pipe_sddl_for_sids,
        is_authorized_aegis_client_executable_path, BrokerRequestDispatcher,
    };
    use aegis_core::{BrokerRequest, BrokerResponse, IpcErrorCode};

    #[test]
    fn broker_sddl_denies_network_and_anonymous_and_excludes_global_interactive_and_everyone() {
        let sddl = build_broker_pipe_sddl();
        assert!(sddl.starts_with("D:P"));
        assert!(sddl.contains("(D;;GA;;;NU)"));
        assert!(sddl.contains("(D;;GA;;;AN)"));
        assert!(sddl.contains("(A;;GA;;;SY)"));
        assert!(sddl.contains("(A;;GA;;;BA)"));
        assert!(!sddl.contains("WD"));
        assert!(!sddl.contains("IU"));
        assert!(!sddl.contains("S-1-5-4"));

        let specific = build_broker_pipe_sddl_for_sids(&[
            "S-1-5-21-1000-2000-3000-1001".to_owned(),
            "IU".to_owned(),
        ]);
        assert!(specific.contains("(A;;GRGW;;;S-1-5-21-1000-2000-3000-1001)"));
        assert!(!specific.contains(";;;IU)"));

        let dispatcher = BrokerRequestDispatcher::new_in_memory();
        let ping = dispatcher.handle_request(&BrokerRequest::PingStatus {});
        assert!(matches!(ping, BrokerResponse::ServiceStatus { .. }));

        let denied = dispatcher.handle_request(&BrokerRequest::BlockAppByPath {
            executable_path: r"C:\Windows\System32\lsass.exe".to_owned(),
        });
        assert_eq!(
            denied,
            BrokerResponse::Denied {
                code: IpcErrorCode::UnauthorizedAction
            }
        );
    }

    #[test]
    fn broker_client_image_verifier_enforces_aegis_app_name_and_safe_locations() {
        let broker_dir = Some(r"c:\program files\aegis lan");
        assert!(is_authorized_aegis_client_executable_path(
            r"C:\Program Files\AEGIS LAN\aegis-app.exe",
            broker_dir
        ));
        assert!(is_authorized_aegis_client_executable_path(
            r"C:\Workspace\AEGIS\target\debug\aegis-app.exe",
            None
        ));
        assert!(!is_authorized_aegis_client_executable_path(
            r"C:\Program Files\AEGIS LAN\untrusted_helper.exe",
            broker_dir
        ));
        assert!(!is_authorized_aegis_client_executable_path(
            r"C:\Users\StandardUser\AppData\Local\Temp\aegis-app.exe",
            Some(r"c:\users\standarduser\appdata\local\temp")
        ));
        assert!(!is_authorized_aegis_client_executable_path(
            r"C:\Users\StandardUser\Downloads\aegis-app.exe",
            None
        ));
        assert!(!is_authorized_aegis_client_executable_path(
            r"\\192.168.1.50\share\aegis-app.exe",
            None
        ));
    }
}
