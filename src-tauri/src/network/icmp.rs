#![allow(unsafe_code)]

use aegis_core::{classify_ipv4_scope, SubnetScopeClass};
use std::ffi::c_void;
use std::net::Ipv4Addr;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::IpHelper::{
    IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, ICMP_ECHO_REPLY, IP_OPTION_INFORMATION,
};

const IP_STATUS_SUCCESS: u32 = 0;
const IP_STATUS_TTL_EXPIRED_TRANSIT: u32 = 11013;
const IP_STATUS_TTL_EXPIRED_REASSEM: u32 = 11014;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IcmpHopOutcome {
    pub responder_ip: Ipv4Addr,
    pub rtt_ms: u32,
    pub reached_target: bool,
}

struct SafeIcmpHandle(HANDLE);

impl SafeIcmpHandle {
    fn open() -> Option<Self> {
        let handle = unsafe { IcmpCreateFile() }.ok()?;
        if handle.is_invalid() {
            return None;
        }
        Some(Self(handle))
    }
}

impl Drop for SafeIcmpHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            let _ = unsafe { IcmpCloseHandle(self.0) };
        }
    }
}

#[repr(C, align(8))]
struct AlignedIcmpReplyBuffer {
    bytes: [u8; 256],
}

pub fn probe_host_icmp_echo(target_ip: Ipv4Addr, timeout_ms: u32) -> Option<u32> {
    if classify_ipv4_scope(target_ip) != SubnetScopeClass::Rfc1918Private {
        return None;
    }
    probe_any_ipv4_icmp_echo(target_ip, timeout_ms)
}

pub fn probe_any_ipv4_icmp_echo(target_ip: Ipv4Addr, timeout_ms: u32) -> Option<u32> {
    if target_ip.is_unspecified() || target_ip.is_multicast() || target_ip.is_broadcast() {
        return None;
    }

    let icmp = SafeIcmpHandle::open()?;
    let dest_addr = u32::from_ne_bytes(target_ip.octets());
    let payload: [u8; 8] = *b"AEGISLAN";
    let mut reply_buf = AlignedIcmpReplyBuffer { bytes: [0u8; 256] };

    let reply_size = u32::try_from(std::mem::size_of::<AlignedIcmpReplyBuffer>()).ok()?;
    let min_reply_size = std::mem::size_of::<ICMP_ECHO_REPLY>() + payload.len();
    if (reply_size as usize) < min_reply_size {
        return None;
    }

    let clamped_timeout = timeout_ms.clamp(50, 2_500);
    let reply_count = unsafe {
        IcmpSendEcho(
            icmp.0,
            dest_addr,
            payload.as_ptr() as *const c_void,
            payload.len() as u16,
            None,
            reply_buf.bytes.as_mut_ptr() as *mut c_void,
            reply_size,
            clamped_timeout,
        )
    };

    if reply_count == 0 {
        return None;
    }

    let reply_ptr = reply_buf.bytes.as_ptr() as *const ICMP_ECHO_REPLY;
    if reply_ptr.is_null() {
        return None;
    }

    let reply = unsafe { std::ptr::read_unaligned(reply_ptr) };
    if reply.Status == IP_STATUS_SUCCESS {
        Some(reply.RoundTripTime)
    } else {
        None
    }
}

pub fn icmp_echo_with_ttl(
    target_ip: Ipv4Addr,
    ttl: u8,
    timeout_ms: u32,
) -> Option<IcmpHopOutcome> {
    if target_ip.is_unspecified()
        || target_ip.is_loopback()
        || target_ip.is_multicast()
        || target_ip.is_broadcast()
    {
        return None;
    }

    let icmp = SafeIcmpHandle::open()?;
    let dest_addr = u32::from_ne_bytes(target_ip.octets());
    let payload: [u8; 8] = *b"AEGISTTL";
    let mut reply_buf = AlignedIcmpReplyBuffer { bytes: [0u8; 256] };

    let reply_size = u32::try_from(std::mem::size_of::<AlignedIcmpReplyBuffer>()).ok()?;
    let min_reply_size = std::mem::size_of::<ICMP_ECHO_REPLY>() + payload.len();
    if (reply_size as usize) < min_reply_size {
        return None;
    }

    let options = IP_OPTION_INFORMATION {
        Ttl: ttl.clamp(1, 64),
        Tos: 0,
        Flags: 0,
        OptionsSize: 0,
        OptionsData: std::ptr::null_mut(),
    };

    let clamped_timeout = timeout_ms.clamp(100, 2_500);
    let reply_count = unsafe {
        IcmpSendEcho(
            icmp.0,
            dest_addr,
            payload.as_ptr() as *const c_void,
            payload.len() as u16,
            Some(&options as *const IP_OPTION_INFORMATION),
            reply_buf.bytes.as_mut_ptr() as *mut c_void,
            reply_size,
            clamped_timeout,
        )
    };

    if reply_count == 0 {
        return None;
    }

    let reply_ptr = reply_buf.bytes.as_ptr() as *const ICMP_ECHO_REPLY;
    if reply_ptr.is_null() {
        return None;
    }

    let reply = unsafe { std::ptr::read_unaligned(reply_ptr) };
    let octets = reply.Address.to_ne_bytes();
    let responder_ip = Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]);

    if reply.Status == IP_STATUS_SUCCESS {
        Some(IcmpHopOutcome {
            responder_ip,
            rtt_ms: reply.RoundTripTime,
            reached_target: true,
        })
    } else if reply.Status == IP_STATUS_TTL_EXPIRED_TRANSIT
        || reply.Status == IP_STATUS_TTL_EXPIRED_REASSEM
    {
        Some(IcmpHopOutcome {
            responder_ip,
            rtt_ms: reply.RoundTripTime,
            reached_target: responder_ip == target_ip,
        })
    } else {
        None
    }
}
