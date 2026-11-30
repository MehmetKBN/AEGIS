use crate::contracts::TrustPosture;
use crate::error::{IpcError, IpcResult};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

pub const MAX_LAN_STRING_CHARS: usize = 128;
pub const MAX_BOUNDED_SWEEP_HOSTS: usize = 254;
pub const MAX_MMDB_FILE_BYTES: usize = 134_217_728;
pub const MAX_MMDB_DECODED_NODES: usize = 4_096;

const MMDB_METADATA_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubnetScopeClass {
    Rfc1918Private,
    NonPrivateExcluded,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RemoteIpScope {
    #[default]
    Unspecified,
    Loopback,
    LanRfc1918,
    LinkLocal,
    Multicast,
    CarrierGradeNat,
    WellKnownPublicDns,
    PublicInternet,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoIpResolution {
    pub scope: RemoteIpScope,
    pub country_code: Option<String>,
    pub country_name: String,
    pub asn_label: Option<String>,
}

pub const fn classify_ipv4_scope(address: Ipv4Addr) -> SubnetScopeClass {
    if address.is_private() {
        SubnetScopeClass::Rfc1918Private
    } else {
        SubnetScopeClass::NonPrivateExcluded
    }
}

pub fn classify_remote_ipv4(address: Ipv4Addr) -> GeoIpResolution {
    let octets = address.octets();

    if address.is_unspecified() {
        return GeoIpResolution {
            scope: RemoteIpScope::Unspecified,
            country_code: None,
            country_name: "Listening / Unbound".to_owned(),
            asn_label: None,
        };
    }

    if address.is_loopback() {
        return GeoIpResolution {
            scope: RemoteIpScope::Loopback,
            country_code: Some("LO".to_owned()),
            country_name: "Loopback (This PC)".to_owned(),
            asn_label: None,
        };
    }

    if address.is_private() {
        return GeoIpResolution {
            scope: RemoteIpScope::LanRfc1918,
            country_code: Some("LAN".to_owned()),
            country_name: "Local Network (RFC1918)".to_owned(),
            asn_label: None,
        };
    }

    if address.is_link_local() {
        return GeoIpResolution {
            scope: RemoteIpScope::LinkLocal,
            country_code: Some("LL".to_owned()),
            country_name: "Link-Local (APIPA)".to_owned(),
            asn_label: None,
        };
    }

    if address.is_multicast() || address.is_broadcast() {
        return GeoIpResolution {
            scope: RemoteIpScope::Multicast,
            country_code: Some("MC".to_owned()),
            country_name: "Multicast / Broadcast".to_owned(),
            asn_label: None,
        };
    }

    if octets[0] == 100 && (64..=127).contains(&octets[1]) {
        return GeoIpResolution {
            scope: RemoteIpScope::CarrierGradeNat,
            country_code: Some("CGN".to_owned()),
            country_name: "ISP Carrier-Grade NAT".to_owned(),
            asn_label: None,
        };
    }

    match octets {
        [1, 1, 1, 1] | [1, 0, 0, 1] | [1, 1, 1, 2] | [1, 0, 0, 2] => {
            return GeoIpResolution {
                scope: RemoteIpScope::WellKnownPublicDns,
                country_code: Some("ANY".to_owned()),
                country_name: "Cloudflare Anycast DNS".to_owned(),
                asn_label: Some("AS13335 Cloudflare".to_owned()),
            };
        }
        [8, 8, 8, 8] | [8, 8, 4, 4] => {
            return GeoIpResolution {
                scope: RemoteIpScope::WellKnownPublicDns,
                country_code: Some("ANY".to_owned()),
                country_name: "Google Public DNS".to_owned(),
                asn_label: Some("AS15169 Google".to_owned()),
            };
        }
        [9, 9, 9, 9] | [149, 112, 112, 112] => {
            return GeoIpResolution {
                scope: RemoteIpScope::WellKnownPublicDns,
                country_code: Some("ANY".to_owned()),
                country_name: "Quad9 Anycast DNS".to_owned(),
                asn_label: Some("AS19281 Quad9".to_owned()),
            };
        }
        [208, 67, 222, 222] | [208, 67, 220, 220] => {
            return GeoIpResolution {
                scope: RemoteIpScope::WellKnownPublicDns,
                country_code: Some("ANY".to_owned()),
                country_name: "Cisco OpenDNS".to_owned(),
                asn_label: Some("AS36692 OpenDNS".to_owned()),
            };
        }
        _ => {}
    }

    GeoIpResolution {
        scope: RemoteIpScope::PublicInternet,
        country_code: None,
        country_name: "Public Internet".to_owned(),
        asn_label: None,
    }
}

#[derive(Debug, Clone)]
pub struct OfflineMmdbReader {
    data: Vec<u8>,
    node_count: u32,
    record_size: u16,
    ip_version: u16,
    tree_byte_size: usize,
    ipv4_start_node: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MmdbValue {
    Text(String),
    Uint(u64),
    Map(Vec<(String, MmdbValue)>),
    Other,
}

impl OfflineMmdbReader {
    pub fn from_bytes(raw: Vec<u8>) -> Option<Self> {
        if raw.len() < 64 || raw.len() > MAX_MMDB_FILE_BYTES {
            return None;
        }

        let search_start = raw.len().saturating_sub(131_072);
        let tail = &raw[search_start..];
        let marker_rel = tail
            .windows(MMDB_METADATA_MARKER.len())
            .rposition(|win| win == MMDB_METADATA_MARKER)?;
        let meta_offset = search_start + marker_rel + MMDB_METADATA_MARKER.len();

        let mut meta_budget = MAX_MMDB_DECODED_NODES;
        let (meta_val, _) =
            decode_mmdb_value(&raw, meta_offset, meta_offset, 0, &mut meta_budget)?;
        let MmdbValue::Map(entries) = meta_val else {
            return None;
        };

        let mut node_count: Option<u32> = None;
        let mut record_size: Option<u16> = None;
        let mut ip_version: Option<u16> = None;

        for (k, v) in entries {
            match (k.as_str(), v) {
                ("node_count", MmdbValue::Uint(n)) => node_count = u32::try_from(n).ok(),
                ("record_size", MmdbValue::Uint(r)) => record_size = u16::try_from(r).ok(),
                ("ip_version", MmdbValue::Uint(ver)) => ip_version = u16::try_from(ver).ok(),
                _ => {}
            }
        }

        let nc = node_count.filter(|&n| n > 0 && n <= 33_554_432)?;
        let rs = record_size.filter(|&r| r == 24 || r == 28 || r == 32)?;
        let ipv = ip_version.filter(|&v| v == 4 || v == 6)?;

        let node_byte_size = (usize::from(rs) * 2) / 8;
        let tree_byte_size = (nc as usize).checked_mul(node_byte_size)?;
        if tree_byte_size + 16 >= meta_offset {
            return None;
        }

        let mut reader = Self {
            data: raw,
            node_count: nc,
            record_size: rs,
            ip_version: ipv,
            tree_byte_size,
            ipv4_start_node: 0,
        };

        if ipv == 6 {
            let mut node = 0u32;
            for _ in 0..96 {
                if node >= nc {
                    break;
                }
                node = reader.read_node_record(node, 0)?;
            }
            reader.ipv4_start_node = node;
        }

        Some(reader)
    }

    fn read_node_record(&self, node_index: u32, bit: u8) -> Option<u32> {
        let node_bytes = (usize::from(self.record_size) * 2) / 8;
        let offset = (node_index as usize).checked_mul(node_bytes)?;
        if offset + node_bytes > self.tree_byte_size || offset + node_bytes > self.data.len() {
            return None;
        }
        let slice = &self.data[offset..offset + node_bytes];

        match (self.record_size, bit) {
            (24, 0) => Some(u32::from_be_bytes([0, slice[0], slice[1], slice[2]])),
            (24, _) => Some(u32::from_be_bytes([0, slice[3], slice[4], slice[5]])),
            (28, 0) => {
                let high = u32::from(slice[3] >> 4);
                let low = u32::from_be_bytes([0, slice[0], slice[1], slice[2]]);
                Some((high << 24) | low)
            }
            (28, _) => {
                let high = u32::from(slice[3] & 0x0F);
                let low = u32::from_be_bytes([0, slice[4], slice[5], slice[6]]);
                Some((high << 24) | low)
            }
            (32, 0) => Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]])),
            (32, _) => Some(u32::from_be_bytes([slice[4], slice[5], slice[6], slice[7]])),
            _ => None,
        }
    }

    pub fn resolve_ipv4(&self, ip: Ipv4Addr) -> GeoIpResolution {
        let mut base = classify_remote_ipv4(ip);
        if base.scope != RemoteIpScope::PublicInternet {
            return base;
        }

        let raw_ip = u32::from(ip);
        let mut node = if self.ip_version == 6 {
            self.ipv4_start_node
        } else {
            0
        };

        for bit_pos in (0..32).rev() {
            if node >= self.node_count {
                break;
            }
            let bit = ((raw_ip >> bit_pos) & 1) as u8;
            let Some(next) = self.read_node_record(node, bit) else {
                return base;
            };
            node = next;
        }

        if node <= self.node_count {
            return base;
        }

        let data_section_start = self.tree_byte_size + 16;
        let rel_offset = (node as usize).saturating_sub(self.node_count as usize + 16);
        let record_offset = data_section_start.saturating_add(rel_offset);
        if record_offset >= self.data.len() {
            return base;
        }

        let mut lookup_budget = MAX_MMDB_DECODED_NODES;
        let Some((MmdbValue::Map(root_map), _)) = decode_mmdb_value(
            &self.data,
            data_section_start,
            record_offset,
            0,
            &mut lookup_budget,
        ) else {
            return base;
        };

        let mut iso_code: Option<String> = None;
        let mut country_en: Option<String> = None;
        let mut asn_org: Option<String> = None;

        for (k, v) in root_map {
            match (k.as_str(), v) {
                ("country_code", MmdbValue::Text(code)) if iso_code.is_none() => {
                    iso_code = sanitize_lan_text(&code);
                }
                ("country_name", MmdbValue::Text(name)) if country_en.is_none() => {
                    country_en = sanitize_lan_text(&name);
                }
                ("autonomous_system_organization" | "as_org" | "isp", MmdbValue::Text(org))
                    if asn_org.is_none() =>
                {
                    asn_org = sanitize_lan_text(&org);
                }
                ("country" | "registered_country", MmdbValue::Map(country_map)) => {
                    for (ck, cv) in country_map {
                        match (ck.as_str(), cv) {
                            ("iso_code", MmdbValue::Text(code)) if iso_code.is_none() => {
                                iso_code = sanitize_lan_text(&code);
                            }
                            ("names", MmdbValue::Map(names_map)) if country_en.is_none() => {
                                for (nk, nv) in names_map {
                                    if nk == "en" {
                                        if let MmdbValue::Text(en_str) = nv {
                                            country_en = sanitize_lan_text(&en_str);
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }

        if let Some(code) = iso_code {
            base.country_name = country_en.unwrap_or_else(|| format!("Country ({code})"));
            base.country_code = Some(code);
        } else if let Some(name) = country_en {
            base.country_name = name;
        }
        base.asn_label = asn_org;
        base
    }
}

fn decode_mmdb_size(
    buf: &[u8],
    cursor: usize,
    raw_size_bits: usize,
) -> Option<(usize, usize)> {
    if raw_size_bits < 29 {
        return Some((raw_size_bits, cursor));
    }
    if raw_size_bits == 29 {
        let b0 = *buf.get(cursor)? as usize;
        return Some((29 + b0, cursor + 1));
    }
    if raw_size_bits == 30 {
        let b0 = *buf.get(cursor)? as usize;
        let b1 = *buf.get(cursor + 1)? as usize;
        return Some((285 + ((b0 << 8) | b1), cursor + 2));
    }
    let b0 = *buf.get(cursor)? as usize;
    let b1 = *buf.get(cursor + 1)? as usize;
    let b2 = *buf.get(cursor + 2)? as usize;
    Some((65_821 + ((b0 << 16) | (b1 << 8) | b2), cursor + 3))
}

fn decode_mmdb_value(
    buf: &[u8],
    data_section_base: usize,
    offset: usize,
    depth: usize,
    budget_remaining: &mut usize,
) -> Option<(MmdbValue, usize)> {
    if *budget_remaining == 0 || depth > 6 || offset >= buf.len() {
        return None;
    }
    *budget_remaining -= 1;

    let ctrl = *buf.get(offset)?;
    let mut type_id = (ctrl >> 5) as usize;
    let size_bits = (ctrl & 0x1F) as usize;
    let mut cursor = offset + 1;

    if type_id == 1 {
        let ptr_size = (size_bits >> 3) & 0x03;
        let ptr_low_bits = size_bits & 0x07;
        let (rel_ptr, next_cursor) = match ptr_size {
            0 => {
                let b0 = *buf.get(cursor)? as usize;
                ((ptr_low_bits << 8) | b0, cursor + 1)
            }
            1 => {
                let b0 = *buf.get(cursor)? as usize;
                let b1 = *buf.get(cursor + 1)? as usize;
                (2048 + ((ptr_low_bits << 16) | (b0 << 8) | b1), cursor + 2)
            }
            2 => {
                let b0 = *buf.get(cursor)? as usize;
                let b1 = *buf.get(cursor + 1)? as usize;
                let b2 = *buf.get(cursor + 2)? as usize;
                (
                    526_336 + ((ptr_low_bits << 24) | (b0 << 16) | (b1 << 8) | b2),
                    cursor + 3,
                )
            }
            _ => {
                let b0 = *buf.get(cursor)?;
                let b1 = *buf.get(cursor + 1)?;
                let b2 = *buf.get(cursor + 2)?;
                let b3 = *buf.get(cursor + 3)?;
                (u32::from_be_bytes([b0, b1, b2, b3]) as usize, cursor + 4)
            }
        };
        let target = data_section_base.checked_add(rel_ptr)?;
        if target >= buf.len() {
            return None;
        }
        let (resolved, _) =
            decode_mmdb_value(buf, data_section_base, target, depth + 1, budget_remaining)?;
        return Some((resolved, next_cursor));
    }

    if type_id == 0 {
        let ext = *buf.get(cursor)? as usize;
        type_id = ext + 7;
        cursor += 1;
    }

    let (size, after_size) = decode_mmdb_size(buf, cursor, size_bits)?;
    cursor = after_size;

    match type_id {
        2 => {
            if size > 512 || cursor + size > buf.len() {
                let end = cursor.checked_add(size)?;
                if end > buf.len() {
                    return None;
                }
                return Some((MmdbValue::Other, end));
            }
            let s = String::from_utf8_lossy(&buf[cursor..cursor + size]).into_owned();
            Some((MmdbValue::Text(s), cursor + size))
        }
        5 | 6 | 9 => {
            if size > 8 || cursor + size > buf.len() {
                return None;
            }
            let mut val = 0u64;
            for &b in &buf[cursor..cursor + size] {
                val = (val << 8) | u64::from(b);
            }
            Some((MmdbValue::Uint(val), cursor + size))
        }
        7 => {
            if size > 64 {
                return None;
            }
            let mut entries = Vec::with_capacity(size.min(16));
            for _ in 0..size {
                let (k_val, next_k) =
                    decode_mmdb_value(buf, data_section_base, cursor, depth + 1, budget_remaining)?;
                cursor = next_k;
                let (v_val, next_v) =
                    decode_mmdb_value(buf, data_section_base, cursor, depth + 1, budget_remaining)?;
                cursor = next_v;
                if let MmdbValue::Text(key_str) = k_val {
                    entries.push((key_str, v_val));
                }
            }
            Some((MmdbValue::Map(entries), cursor))
        }
        11 => {
            if size > 64 {
                return None;
            }
            for _ in 0..size {
                let (_, next_item) =
                    decode_mmdb_value(buf, data_section_base, cursor, depth + 1, budget_remaining)?;
                cursor = next_item;
            }
            Some((MmdbValue::Other, cursor))
        }
        14 => Some((MmdbValue::Other, cursor)),
        _ => {
            let end = cursor.checked_add(size)?;
            if end > buf.len() {
                return None;
            }
            Some((MmdbValue::Other, end))
        }
    }
}

pub fn compute_ipv4_subnet_cidr(address: Ipv4Addr, prefix_len: u8) -> Option<String> {
    if prefix_len == 0 || prefix_len > 32 {
        return None;
    }

    let raw_ip = u32::from(address);
    let mask = if prefix_len == 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - u32::from(prefix_len))
    };
    let network = Ipv4Addr::from(raw_ip & mask);
    Some(format!("{network}/{prefix_len}"))
}

pub fn enumerate_bounded_scan_targets(host_ip: Ipv4Addr, prefix_len: u8) -> Vec<Ipv4Addr> {
    if classify_ipv4_scope(host_ip) != SubnetScopeClass::Rfc1918Private {
        return Vec::new();
    }
    if prefix_len == 0 || prefix_len > 30 {
        return Vec::new();
    }

    let effective_prefix = prefix_len.clamp(24, 30);
    let host_bits = 32 - u32::from(effective_prefix);
    let total_addresses = 1u32 << host_bits;
    if total_addresses < 4 {
        return Vec::new();
    }

    let mask = u32::MAX << host_bits;
    let network_base = u32::from(host_ip) & mask;
    let first_usable = network_base.saturating_add(1);
    let last_usable = network_base.saturating_add(total_addresses - 2);

    let mut targets = Vec::with_capacity(MAX_BOUNDED_SWEEP_HOSTS);
    for raw in first_usable..=last_usable {
        let candidate = Ipv4Addr::from(raw);
        if classify_ipv4_scope(candidate) == SubnetScopeClass::Rfc1918Private {
            targets.push(candidate);
            if targets.len() >= MAX_BOUNDED_SWEEP_HOSTS {
                break;
            }
        }
    }
    targets
}

pub fn is_same_bounded_subnet(host_ip: Ipv4Addr, prefix_len: u8, target_ip: Ipv4Addr) -> bool {
    if classify_ipv4_scope(host_ip) != SubnetScopeClass::Rfc1918Private
        || classify_ipv4_scope(target_ip) != SubnetScopeClass::Rfc1918Private
    {
        return false;
    }
    let effective_prefix = prefix_len.clamp(24, 30);
    let mask = u32::MAX << (32 - u32::from(effective_prefix));
    (u32::from(host_ip) & mask) == (u32::from(target_ip) & mask)
}

pub fn normalize_mac_address(bytes: &[u8]) -> Option<String> {
    if bytes.len() != 6 {
        return None;
    }
    let all_zero = bytes.iter().all(|b| *b == 0);
    let all_broadcast = bytes.iter().all(|b| *b == 0xFF);
    if all_zero || all_broadcast {
        return None;
    }
    Some(format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    ))
}

pub fn is_unicast_mac_str(mac: &str) -> bool {
    let trimmed = mac.trim();
    let Some(head) = trimmed.get(..2) else {
        return false;
    };
    let Ok(first_octet) = u8::from_str_radix(head, 16) else {
        return false;
    };
    (first_octet & 0x01) == 0
}

pub fn parse_unicast_mac_octets(mac_str: &str) -> IpcResult<[u8; 6]> {
    let trimmed = mac_str.trim();
    let parts: Vec<&str> = if trimmed.contains(':') {
        trimmed.split(':').collect()
    } else if trimmed.contains('-') {
        trimmed.split('-').collect()
    } else {
        return Err(IpcError::invalid_input());
    };

    if parts.len() != 6 {
        return Err(IpcError::invalid_input());
    }

    let mut octets = [0u8; 6];
    for (idx, part) in parts.iter().enumerate() {
        if part.len() != 2 {
            return Err(IpcError::invalid_input());
        }
        octets[idx] = u8::from_str_radix(part, 16).map_err(|_| IpcError::invalid_input())?;
    }

    let all_zero = octets.iter().all(|&b| b == 0);
    let all_broadcast = octets.iter().all(|&b| b == 0xFF);
    let is_multicast = (octets[0] & 0x01) != 0;
    if all_zero || all_broadcast || is_multicast {
        return Err(IpcError::invalid_input());
    }

    Ok(octets)
}

pub fn build_wake_on_lan_magic_packet(mac_str: &str) -> IpcResult<[u8; 102]> {
    let mac_bytes = parse_unicast_mac_octets(mac_str)?;
    let mut packet = [0xFFu8; 102];
    for slot in 0..16usize {
        let start = 6 + (slot * 6);
        packet[start..start + 6].copy_from_slice(&mac_bytes);
    }
    Ok(packet)
}

pub fn compute_directed_broadcast_ipv4(host_ip: Ipv4Addr, prefix_len: u8) -> Option<Ipv4Addr> {
    if classify_ipv4_scope(host_ip) != SubnetScopeClass::Rfc1918Private {
        return None;
    }
    if prefix_len == 0 || prefix_len > 30 {
        return None;
    }
    let effective_prefix = prefix_len.clamp(24, 30);
    let host_bits = 32 - u32::from(effective_prefix);
    let host_mask = (1u32 << host_bits) - 1;
    let broadcast_raw = u32::from(host_ip) | host_mask;
    Some(Ipv4Addr::from(broadcast_raw))
}

pub fn validate_traceroute_target_ipv4(
    raw_target: &str,
    trust_posture: TrustPosture,
) -> IpcResult<Ipv4Addr> {
    let trimmed = raw_target.trim();
    let ip = trimmed
        .parse::<Ipv4Addr>()
        .map_err(|_| IpcError::invalid_input())?;

    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_link_local()
    {
        return Err(IpcError::invalid_input());
    }

    if ip.is_private() && trust_posture != TrustPosture::TrustedHome {
        return Err(IpcError::sandbox_restricted());
    }

    Ok(ip)
}

pub fn sanitize_lan_text(raw: &str) -> Option<String> {
    let mut cleaned = String::with_capacity(raw.len().min(MAX_LAN_STRING_CHARS));
    let mut chars = raw.chars().peekable();
    let mut prev_space = false;

    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            if chars.peek() == Some(&'[') {
                let _ = chars.next();
                while let Some(&esc_ch) = chars.peek() {
                    let _ = chars.next();
                    if ('@'..='~').contains(&esc_ch) {
                        break;
                    }
                }
            }
            continue;
        }

        if ch.is_control() {
            continue;
        }

        if ch.is_whitespace() {
            if !prev_space && !cleaned.is_empty() {
                cleaned.push(' ');
                prev_space = true;
            }
        } else {
            cleaned.push(ch);
            prev_space = false;
        }

        if cleaned.chars().count() >= MAX_LAN_STRING_CHARS {
            break;
        }
    }

    let trimmed = cleaned.trim().to_owned();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

pub fn sanitize_lan_bytes(raw: &[u8]) -> Option<String> {
    let lossy = String::from_utf8_lossy(raw);
    sanitize_lan_text(&lossy)
}

const VPN_ADAPTER_KEYWORDS: &[&str] = &[
    "wireguard",
    "wintun",
    "tailscale",
    "openvpn",
    "tap-windows",
    "cisco anyconnect",
    "pangp",
    "globalprotect",
    "fortinet",
    "zerotier",
    "nordlynx",
    "cloudflare warp",
    "protonvpn",
    "mullvad",
    "wan miniport",
    "hyper-v virtual",
    "vethernet (wsl",
];

pub fn detect_vpn_or_tunnel_adapter(
    if_type: u32,
    friendly_name: &str,
    description: &str,
) -> bool {
    if if_type == 131 || if_type == 23 || if_type == 53 {
        return true;
    }

    let friendly_lower = friendly_name.to_ascii_lowercase();
    let description_lower = description.to_ascii_lowercase();

    VPN_ADAPTER_KEYWORDS
        .iter()
        .any(|keyword| friendly_lower.contains(keyword) || description_lower.contains(keyword))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geoip_scope_classifier_identifies_rfc1918_loopback_multicast_and_public_dns() {
        assert_eq!(
            classify_remote_ipv4(Ipv4Addr::new(192, 168, 1, 25)).scope,
            RemoteIpScope::LanRfc1918
        );
        assert_eq!(
            classify_remote_ipv4(Ipv4Addr::new(10, 0, 0, 5)).scope,
            RemoteIpScope::LanRfc1918
        );
        assert_eq!(
            classify_remote_ipv4(Ipv4Addr::new(172, 16, 12, 4)).scope,
            RemoteIpScope::LanRfc1918
        );
        assert_eq!(
            classify_remote_ipv4(Ipv4Addr::new(127, 0, 0, 1)).scope,
            RemoteIpScope::Loopback
        );
        assert_eq!(
            classify_remote_ipv4(Ipv4Addr::new(169, 254, 10, 20)).scope,
            RemoteIpScope::LinkLocal
        );
        assert_eq!(
            classify_remote_ipv4(Ipv4Addr::new(224, 0, 0, 251)).scope,
            RemoteIpScope::Multicast
        );
        assert_eq!(
            classify_remote_ipv4(Ipv4Addr::new(100, 64, 10, 1)).scope,
            RemoteIpScope::CarrierGradeNat
        );
        let cf = classify_remote_ipv4(Ipv4Addr::new(1, 1, 1, 1));
        assert_eq!(cf.scope, RemoteIpScope::WellKnownPublicDns);
        assert!(cf.country_name.contains("Cloudflare"));

        let pub_ip = classify_remote_ipv4(Ipv4Addr::new(93, 184, 216, 34));
        assert_eq!(pub_ip.scope, RemoteIpScope::PublicInternet);
        assert!(pub_ip.country_code.is_none());

        assert!(OfflineMmdbReader::from_bytes(vec![0u8; 32]).is_none());
    }

    #[test]
    fn wake_on_lan_magic_packet_builder_constructs_exact_102_byte_payload_and_rejects_invalid_macs() {
        let pkt_res = build_wake_on_lan_magic_packet("F4:B3:01:12:34:56");
        assert!(pkt_res.is_ok());
        if let Ok(pkt) = pkt_res {
            assert_eq!(pkt.len(), 102);
            assert_eq!(&pkt[0..6], &[0xFF; 6]);
            for repetition in 0..16usize {
                let offset = 6 + repetition * 6;
                assert_eq!(
                    &pkt[offset..offset + 6],
                    &[0xF4, 0xB3, 0x01, 0x12, 0x34, 0x56]
                );
            }
        }

        assert!(build_wake_on_lan_magic_packet("00:00:00:00:00:00").is_err());
        assert!(build_wake_on_lan_magic_packet("FF:FF:FF:FF:FF:FF").is_err());
        assert!(build_wake_on_lan_magic_packet("01:00:5E:00:00:FB").is_err());
        assert!(build_wake_on_lan_magic_packet("invalid-mac").is_err());

        assert_eq!(
            compute_directed_broadcast_ipv4(Ipv4Addr::new(192, 168, 1, 20), 24),
            Some(Ipv4Addr::new(192, 168, 1, 255))
        );
        assert!(validate_traceroute_target_ipv4("127.0.0.1", TrustPosture::TrustedHome).is_err());
        assert!(validate_traceroute_target_ipv4("224.0.0.251", TrustPosture::TrustedHome).is_err());
        assert!(
            validate_traceroute_target_ipv4("192.168.1.1", TrustPosture::PassiveSandbox).is_err()
        );
        assert!(validate_traceroute_target_ipv4("192.168.1.1", TrustPosture::TrustedHome).is_ok());
        assert!(validate_traceroute_target_ipv4("1.1.1.1", TrustPosture::PassiveSandbox).is_ok());
    }

    #[test]
    fn mmdb_decoder_enforces_global_node_budget_against_pointer_dag_explosion() {
        let mut dag_buf = Vec::new();
        dag_buf.extend_from_slice(&[0x1D, 4, 35]);
        let level1_offset = 3 + (64 * 2);
        for _ in 0..64 {
            dag_buf.extend_from_slice(&[0x20, level1_offset as u8]);
        }
        dag_buf.extend_from_slice(&[0x1D, 4, 35]);
        let level2_offset = level1_offset + 3 + (64 * 2);
        let ptr_hi = 0x20 | (((level2_offset >> 8) & 0x07) as u8);
        let ptr_lo = (level2_offset & 0xFF) as u8;
        for _ in 0..64 {
            dag_buf.extend_from_slice(&[ptr_hi, ptr_lo]);
        }
        dag_buf.extend_from_slice(&[0x41, b'x']);

        let mut budget = MAX_MMDB_DECODED_NODES;
        let res = decode_mmdb_value(&dag_buf, 0, 0, 0, &mut budget);
        assert!(res.is_none());
        assert_eq!(budget, 0);
    }
}
