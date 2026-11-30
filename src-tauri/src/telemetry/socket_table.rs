#![allow(unsafe_code)]

use aegis_core::{normalize_windows_verbatim_path, TransportProtocol};
use std::collections::HashMap;
use std::ffi::c_void;
use std::net::Ipv4Addr;
use windows::core::PWSTR;
use windows::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, HANDLE};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
    MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::AF_INET;
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

const MAX_SOCKET_TABLE_BYTES: u32 = 4_194_304;
const MAX_SOCKET_ENTRIES: usize = 16_384;

struct ProcessHandleGuard(HANDLE);

impl Drop for ProcessHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct RawOwnedSocketRow {
    pub pid: u32,
    pub protocol: TransportProtocol,
    pub local_ipv4: Ipv4Addr,
    pub local_port: u16,
    pub remote_ipv4: Ipv4Addr,
    pub remote_port: u16,
    pub state_label: &'static str,
}

fn tcp_state_to_label(raw_state: u32) -> &'static str {
    match raw_state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

fn decode_network_port(raw_dword: u32) -> u16 {
    u16::from_be((raw_dword & 0xFFFF) as u16)
}

fn decode_network_ipv4(raw_dword: u32) -> Ipv4Addr {
    Ipv4Addr::from(u32::from_be(raw_dword))
}

pub fn query_process_executable_path(pid: u32) -> Option<String> {
    if pid == 0 || pid == 4 {
        return None;
    }

    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let _guard = ProcessHandleGuard(handle);

    let mut wide_buf = vec![0u16; 520];
    let mut char_len = wide_buf.len() as u32;

    let res = unsafe {
        QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(wide_buf.as_mut_ptr()),
            &mut char_len,
        )
    };
    if res.is_err() || char_len == 0 || (char_len as usize) > wide_buf.len() {
        return None;
    }

    let decoded = String::from_utf16_lossy(&wide_buf[..char_len as usize]);
    let normalized = normalize_windows_verbatim_path(&decoded);
    if normalized.is_empty() {
        None
    } else {
        Some(normalized)
    }
}

fn read_tcp_v4_rows() -> Vec<RawOwnedSocketRow> {
    let mut buf_size = 32_768u32;
    let mut buffer = vec![0u64; (buf_size as usize).div_ceil(8)];
    let mut succeeded = false;

    for _ in 0..4 {
        let code = unsafe {
            GetExtendedTcpTable(
                Some(buffer.as_mut_ptr().cast::<c_void>()),
                &mut buf_size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if code == ERROR_SUCCESS.0 {
            succeeded = true;
            break;
        }
        if code == ERROR_INSUFFICIENT_BUFFER.0 && buf_size <= MAX_SOCKET_TABLE_BYTES {
            let word_len = (buf_size as usize).div_ceil(8);
            buffer.resize(word_len, 0);
            buf_size = (word_len * 8) as u32;
            continue;
        }
        return Vec::new();
    }

    let byte_len = buffer.len() * 8;
    if !succeeded || byte_len < std::mem::size_of::<u32>() {
        return Vec::new();
    }

    let table_ptr = buffer.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
    let raw_count = unsafe { (*table_ptr).dwNumEntries as usize };
    let max_fit = byte_len
        .saturating_sub(std::mem::size_of::<u32>())
        / std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
    let safe_count = raw_count.min(max_fit).min(MAX_SOCKET_ENTRIES);
    if safe_count == 0 {
        return Vec::new();
    }

    let rows_ptr = unsafe { (*table_ptr).table.as_ptr() };
    let rows = unsafe { std::slice::from_raw_parts(rows_ptr, safe_count) };

    let mut out = Vec::with_capacity(safe_count);
    for row in rows {
        if row.dwOwningPid == 0 {
            continue;
        }
        let is_listen = row.dwState == 2;
        out.push(RawOwnedSocketRow {
            pid: row.dwOwningPid,
            protocol: TransportProtocol::Tcp,
            local_ipv4: decode_network_ipv4(row.dwLocalAddr),
            local_port: decode_network_port(row.dwLocalPort),
            remote_ipv4: if is_listen {
                Ipv4Addr::UNSPECIFIED
            } else {
                decode_network_ipv4(row.dwRemoteAddr)
            },
            remote_port: if is_listen {
                0
            } else {
                decode_network_port(row.dwRemotePort)
            },
            state_label: tcp_state_to_label(row.dwState),
        });
    }
    out
}

fn read_udp_v4_rows() -> Vec<RawOwnedSocketRow> {
    let mut buf_size = 16_384u32;
    let mut buffer = vec![0u64; (buf_size as usize).div_ceil(8)];
    let mut succeeded = false;

    for _ in 0..4 {
        let code = unsafe {
            GetExtendedUdpTable(
                Some(buffer.as_mut_ptr().cast::<c_void>()),
                &mut buf_size,
                false,
                AF_INET.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if code == ERROR_SUCCESS.0 {
            succeeded = true;
            break;
        }
        if code == ERROR_INSUFFICIENT_BUFFER.0 && buf_size <= MAX_SOCKET_TABLE_BYTES {
            let word_len = (buf_size as usize).div_ceil(8);
            buffer.resize(word_len, 0);
            buf_size = (word_len * 8) as u32;
            continue;
        }
        return Vec::new();
    }

    let byte_len = buffer.len() * 8;
    if !succeeded || byte_len < std::mem::size_of::<u32>() {
        return Vec::new();
    }

    let table_ptr = buffer.as_ptr().cast::<MIB_UDPTABLE_OWNER_PID>();
    let raw_count = unsafe { (*table_ptr).dwNumEntries as usize };
    let max_fit = byte_len
        .saturating_sub(std::mem::size_of::<u32>())
        / std::mem::size_of::<MIB_UDPROW_OWNER_PID>();
    let safe_count = raw_count.min(max_fit).min(MAX_SOCKET_ENTRIES);
    if safe_count == 0 {
        return Vec::new();
    }

    let rows_ptr = unsafe { (*table_ptr).table.as_ptr() };
    let rows = unsafe { std::slice::from_raw_parts(rows_ptr, safe_count) };

    let mut out = Vec::with_capacity(safe_count);
    for row in rows {
        if row.dwOwningPid == 0 {
            continue;
        }
        out.push(RawOwnedSocketRow {
            pid: row.dwOwningPid,
            protocol: TransportProtocol::Udp,
            local_ipv4: decode_network_ipv4(row.dwLocalAddr),
            local_port: decode_network_port(row.dwLocalPort),
            remote_ipv4: Ipv4Addr::UNSPECIFIED,
            remote_port: 0,
            state_label: "BOUND",
        });
    }
    out
}

pub fn read_live_owned_sockets_and_paths() -> (Vec<RawOwnedSocketRow>, HashMap<u32, Option<String>>)
{
    let mut sockets = read_tcp_v4_rows();
    sockets.extend(read_udp_v4_rows());

    let mut pid_paths: HashMap<u32, Option<String>> = HashMap::new();
    for item in &sockets {
        pid_paths
            .entry(item.pid)
            .or_insert_with(|| query_process_executable_path(item.pid));
    }

    (sockets, pid_paths)
}
