use crate::network::{
    classify_ipv4_scope, sanitize_lan_bytes, sanitize_lan_text, SubnetScopeClass,
};
use std::net::Ipv4Addr;

pub const MAX_MDNS_PACKET_BYTES: usize = 9_000;
pub const MAX_SSDP_PACKET_BYTES: usize = 8_192;
pub const MAX_NBNS_PACKET_BYTES: usize = 1_500;
pub const MAX_DNS_PTR_PACKET_BYTES: usize = 1_500;
pub const MAX_DNS_BENCHMARK_PACKET_BYTES: usize = 512;
pub const MAX_UPNP_XML_BYTES: usize = 65_536;
const MAX_DNS_RECORDS_PER_PACKET: usize = 64;
const MAX_COMPRESSION_JUMPS: usize = 16;
const MAX_DNS_NAME_BYTES: usize = 253;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParserError {
    PacketTooShort,
    PacketTooLarge,
    MalformedHeader,
    CompressionLoopOrOutOfBounds,
    RecordLimitExceeded,
    SsrfBlocked,
    XmlOversized,
    XmlExternalEntityBlocked,
    MalformedXml,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MdnsHostRecord {
    pub hostname: Option<String>,
    pub friendly_name: Option<String>,
    pub model_hint: Option<String>,
    pub services: Vec<String>,
    pub ipv4_addresses: Vec<Ipv4Addr>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SsdpAnnouncement {
    pub location: Option<String>,
    pub server: Option<String>,
    pub usn: Option<String>,
    pub st: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedSsdpLocation {
    pub host_ip: Ipv4Addr,
    pub port: u16,
    pub path: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpnpDeviceMetadata {
    pub friendly_name: Option<String>,
    pub manufacturer: Option<String>,
    pub model_name: Option<String>,
    pub device_type: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NbnsHostRecord {
    pub workstation_name: Option<String>,
    pub group_name: Option<String>,
}

pub fn build_mdns_services_query() -> Vec<u8> {
    let mut pkt = Vec::with_capacity(48);
    pkt.extend_from_slice(&[
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    for label in ["_services", "_dns-sd", "_udp", "local"] {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0x00);
    pkt.extend_from_slice(&[0x00, 0x0C, 0x00, 0x01]);
    pkt
}

pub fn build_dns_ptr_query(transaction_id: u16, target_ip: Ipv4Addr) -> Vec<u8> {
    let octets = target_ip.octets();
    let tid = transaction_id.to_be_bytes();
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&[
        tid[0], tid[1], 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    let labels = [
        octets[3].to_string(),
        octets[2].to_string(),
        octets[1].to_string(),
        octets[0].to_string(),
        "in-addr".to_owned(),
        "arpa".to_owned(),
    ];
    for label in &labels {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0x00);
    pkt.extend_from_slice(&[0x00, 0x0C, 0x00, 0x01]);
    pkt
}

pub fn build_dns_a_query(transaction_id: u16, domain: &str) -> Result<Vec<u8>, ParserError> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > MAX_DNS_NAME_BYTES {
        return Err(ParserError::MalformedHeader);
    }

    let tid = transaction_id.to_be_bytes();
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&[
        tid[0], tid[1], 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);

    for label in trimmed.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(ParserError::MalformedHeader);
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0x00);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    Ok(pkt)
}

pub fn parse_dns_a_response(
    packet: &[u8],
    expected_txid: u16,
) -> Result<Vec<Ipv4Addr>, ParserError> {
    if packet.len() < 12 {
        return Err(ParserError::PacketTooShort);
    }
    if packet.len() > MAX_DNS_BENCHMARK_PACKET_BYTES {
        return Err(ParserError::PacketTooLarge);
    }

    let rx_txid = u16::from_be_bytes([packet[0], packet[1]]);
    if rx_txid != expected_txid {
        return Err(ParserError::MalformedHeader);
    }

    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & 0x8000) == 0 || (flags & 0x000F) != 0 {
        return Err(ParserError::MalformedHeader);
    }

    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    if qdcount == 0 || qdcount > 4 || ancount == 0 || ancount > MAX_DNS_RECORDS_PER_PACKET {
        return Err(ParserError::RecordLimitExceeded);
    }

    let mut cursor = 12usize;
    for _ in 0..qdcount {
        let (_, next_pos) = decode_dns_name(packet, cursor)?;
        if next_pos + 4 > packet.len() {
            return Err(ParserError::MalformedHeader);
        }
        cursor = next_pos + 4;
    }

    let mut addresses = Vec::new();
    for _ in 0..ancount {
        if cursor >= packet.len() {
            break;
        }
        let (_, after_name) = decode_dns_name(packet, cursor)?;
        if after_name + 10 > packet.len() {
            return Err(ParserError::MalformedHeader);
        }
        let rtype = u16::from_be_bytes([packet[after_name], packet[after_name + 1]]);
        let rdlength =
            u16::from_be_bytes([packet[after_name + 8], packet[after_name + 9]]) as usize;
        let rdata_start = after_name + 10;
        let rdata_end = rdata_start.saturating_add(rdlength);
        if rdata_end > packet.len() {
            return Err(ParserError::CompressionLoopOrOutOfBounds);
        }

        if rtype == 1 && rdlength == 4 {
            addresses.push(Ipv4Addr::new(
                packet[rdata_start],
                packet[rdata_start + 1],
                packet[rdata_start + 2],
                packet[rdata_start + 3],
            ));
        }
        cursor = rdata_end;
    }

    if addresses.is_empty() {
        return Err(ParserError::MalformedHeader);
    }

    Ok(addresses)
}

fn decode_dns_name(packet: &[u8], start_offset: usize) -> Result<(String, usize), ParserError> {
    if start_offset >= packet.len() {
        return Err(ParserError::CompressionLoopOrOutOfBounds);
    }

    let mut labels: Vec<String> = Vec::new();
    let mut total_bytes = 0usize;
    let mut current = start_offset;
    let mut next_after_name: Option<usize> = None;
    let mut jump_count = 0usize;
    let mut visited_offsets = [usize::MAX; MAX_COMPRESSION_JUMPS + 2];

    loop {
        if current >= packet.len() {
            return Err(ParserError::CompressionLoopOrOutOfBounds);
        }

        let len_byte = packet[current];
        if len_byte == 0 {
            let end_pos = next_after_name.unwrap_or(current + 1);
            return Ok((labels.join("."), end_pos));
        }

        let top_two_bits = len_byte & 0xC0;
        if top_two_bits == 0xC0 {
            if current + 1 >= packet.len() {
                return Err(ParserError::CompressionLoopOrOutOfBounds);
            }
            if jump_count >= MAX_COMPRESSION_JUMPS {
                return Err(ParserError::CompressionLoopOrOutOfBounds);
            }

            let target = (((len_byte & 0x3F) as usize) << 8) | (packet[current + 1] as usize);
            if target >= packet.len() || target == current || target == start_offset {
                return Err(ParserError::CompressionLoopOrOutOfBounds);
            }
            if visited_offsets[..jump_count].contains(&target) {
                return Err(ParserError::CompressionLoopOrOutOfBounds);
            }

            if next_after_name.is_none() {
                next_after_name = Some(current + 2);
            }
            visited_offsets[jump_count] = current;
            jump_count += 1;
            current = target;
            continue;
        }

        if top_two_bits != 0 {
            return Err(ParserError::MalformedHeader);
        }

        let label_len = len_byte as usize;
        let label_start = current + 1;
        let label_end = label_start + label_len;
        if label_end > packet.len() {
            return Err(ParserError::CompressionLoopOrOutOfBounds);
        }

        total_bytes = total_bytes.saturating_add(label_len + 1);
        if total_bytes > MAX_DNS_NAME_BYTES {
            return Err(ParserError::CompressionLoopOrOutOfBounds);
        }

        if let Some(clean_label) = sanitize_lan_bytes(&packet[label_start..label_end]) {
            labels.push(clean_label);
        }

        current = label_end;
    }
}

fn push_unique_bounded(list: &mut Vec<String>, item: String) {
    if list.len() < 16 && !list.iter().any(|existing| existing.eq_ignore_ascii_case(&item)) {
        list.push(item);
    }
}

fn clean_local_hostname(raw_name: &str) -> Option<String> {
    let mut trimmed = raw_name.trim().trim_end_matches('.');
    for suffix in [
        ".local",
        ".lan",
        ".home",
        ".internal",
        ".localdomain",
        ".home.arpa",
        ".arpa",
    ] {
        if let Some(without) = trimmed.strip_suffix(suffix) {
            trimmed = without;
            break;
        }
    }
    if trimmed.is_empty()
        || trimmed.starts_with('_')
        || trimmed.contains("._tcp")
        || trimmed.contains("._udp")
        || trimmed.contains("in-addr")
    {
        return None;
    }
    sanitize_lan_text(trimmed)
}

pub fn parse_dns_ptr_response(
    packet: &[u8],
    expected_txid: u16,
) -> Result<Option<String>, ParserError> {
    if packet.len() < 12 {
        return Err(ParserError::PacketTooShort);
    }
    if packet.len() > MAX_DNS_PTR_PACKET_BYTES {
        return Err(ParserError::PacketTooLarge);
    }

    let rx_txid = u16::from_be_bytes([packet[0], packet[1]]);
    if rx_txid != expected_txid {
        return Ok(None);
    }

    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & 0x8000) == 0 || (flags & 0x000F) != 0 {
        return Ok(None);
    }

    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    if qdcount > 8 || ancount > MAX_DNS_RECORDS_PER_PACKET {
        return Err(ParserError::RecordLimitExceeded);
    }
    if ancount == 0 {
        return Ok(None);
    }

    let mut cursor = 12usize;
    for _ in 0..qdcount {
        let (_, next_pos) = decode_dns_name(packet, cursor)?;
        if next_pos + 4 > packet.len() {
            return Err(ParserError::MalformedHeader);
        }
        cursor = next_pos + 4;
    }

    for _ in 0..ancount {
        if cursor >= packet.len() {
            break;
        }
        let (_, after_name) = decode_dns_name(packet, cursor)?;
        if after_name + 10 > packet.len() {
            return Err(ParserError::MalformedHeader);
        }
        let rtype = u16::from_be_bytes([packet[after_name], packet[after_name + 1]]);
        let rdlength =
            u16::from_be_bytes([packet[after_name + 8], packet[after_name + 9]]) as usize;
        let rdata_start = after_name + 10;
        let rdata_end = rdata_start.saturating_add(rdlength);
        if rdata_end > packet.len() {
            return Err(ParserError::CompressionLoopOrOutOfBounds);
        }

        if rtype == 12 {
            let (ptr_target, _) = decode_dns_name(packet, rdata_start)?;
            if let Some(clean) = clean_local_hostname(&ptr_target) {
                return Ok(Some(clean));
            }
        }
        cursor = rdata_end;
    }

    Ok(None)
}

pub fn parse_mdns_packet(packet: &[u8]) -> Result<MdnsHostRecord, ParserError> {
    if packet.len() < 12 {
        return Err(ParserError::PacketTooShort);
    }
    if packet.len() > MAX_MDNS_PACKET_BYTES {
        return Err(ParserError::PacketTooLarge);
    }

    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let nscount = u16::from_be_bytes([packet[8], packet[9]]) as usize;
    let arcount = u16::from_be_bytes([packet[10], packet[11]]) as usize;

    let total_rr = ancount.saturating_add(nscount).saturating_add(arcount);
    if qdcount > MAX_DNS_RECORDS_PER_PACKET || total_rr > MAX_DNS_RECORDS_PER_PACKET {
        return Err(ParserError::RecordLimitExceeded);
    }

    let mut cursor = 12usize;
    for _ in 0..qdcount {
        let (_, next_pos) = decode_dns_name(packet, cursor)?;
        if next_pos + 4 > packet.len() {
            return Err(ParserError::MalformedHeader);
        }
        cursor = next_pos + 4;
    }

    let mut record = MdnsHostRecord::default();

    for _ in 0..total_rr {
        if cursor >= packet.len() {
            break;
        }
        let (rr_name, after_name) = decode_dns_name(packet, cursor)?;
        if after_name + 10 > packet.len() {
            return Err(ParserError::MalformedHeader);
        }

        let rtype = u16::from_be_bytes([packet[after_name], packet[after_name + 1]]);
        let rdlength =
            u16::from_be_bytes([packet[after_name + 8], packet[after_name + 9]]) as usize;
        let rdata_start = after_name + 10;
        let rdata_end = rdata_start.saturating_add(rdlength);

        if rdata_end > packet.len() {
            return Err(ParserError::CompressionLoopOrOutOfBounds);
        }

        match rtype {
            1 if rdlength == 4 => {
                let ip = Ipv4Addr::new(
                    packet[rdata_start],
                    packet[rdata_start + 1],
                    packet[rdata_start + 2],
                    packet[rdata_start + 3],
                );
                if classify_ipv4_scope(ip) == SubnetScopeClass::Rfc1918Private
                    && !record.ipv4_addresses.contains(&ip)
                {
                    record.ipv4_addresses.push(ip);
                }
                if record.hostname.is_none() {
                    record.hostname = clean_local_hostname(&rr_name);
                }
            }
            12 => {
                if let Ok((target_name, _)) = decode_dns_name(packet, rdata_start) {
                    if let Some((instance, service_tail)) = target_name.split_once("._") {
                        if !instance.starts_with('_') && record.friendly_name.is_none() {
                            record.friendly_name = sanitize_lan_text(instance);
                        }
                        let svc = format!("_{}", service_tail.trim_end_matches(".local"));
                        if let Some(clean_svc) = sanitize_lan_text(&svc) {
                            push_unique_bounded(&mut record.services, clean_svc);
                        }
                    } else if target_name.starts_with('_') {
                        let trimmed = target_name.trim_end_matches(".local");
                        if let Some(clean_svc) = sanitize_lan_text(trimmed) {
                            push_unique_bounded(&mut record.services, clean_svc);
                        }
                    }
                }
            }
            33 if rdlength >= 6 => {
                if let Ok((srv_target, _)) = decode_dns_name(packet, rdata_start + 6) {
                    if record.hostname.is_none() {
                        record.hostname = clean_local_hostname(&srv_target);
                    }
                }
            }
            16 => {
                let mut txt_pos = rdata_start;
                while txt_pos < rdata_end {
                    let item_len = packet[txt_pos] as usize;
                    let item_start = txt_pos + 1;
                    let item_end = item_start.saturating_add(item_len);
                    if item_end > rdata_end {
                        break;
                    }
                    if let Some(kv) = sanitize_lan_bytes(&packet[item_start..item_end]) {
                        if let Some((k, v)) = kv.split_once('=') {
                            let key_lower = k.trim().to_ascii_lowercase();
                            let val_clean = sanitize_lan_text(v);
                            if (key_lower == "fn" || key_lower == "ty")
                                && record.friendly_name.is_none()
                            {
                                record.friendly_name = val_clean;
                            } else if (key_lower == "md"
                                || key_lower == "model"
                                || key_lower == "am")
                                && record.model_hint.is_none()
                            {
                                record.model_hint = val_clean;
                            }
                        }
                    }
                    txt_pos = item_end;
                }
            }
            _ => {}
        }

        cursor = rdata_end;
    }

    Ok(record)
}

pub fn build_ssdp_msearch_payload() -> &'static [u8] {
    b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"
}

pub fn parse_ssdp_headers(raw_packet: &[u8]) -> Result<SsdpAnnouncement, ParserError> {
    if raw_packet.len() < 16 {
        return Err(ParserError::PacketTooShort);
    }
    if raw_packet.len() > MAX_SSDP_PACKET_BYTES {
        return Err(ParserError::PacketTooLarge);
    }

    let text = String::from_utf8_lossy(raw_packet);
    let mut announcement = SsdpAnnouncement::default();

    for line in text.lines().take(48) {
        let Some((raw_name, raw_val)) = line.split_once(':') else {
            continue;
        };
        let key = raw_name.trim().to_ascii_lowercase();
        let val = sanitize_lan_text(raw_val);

        match key.as_str() {
            "location" => announcement.location = val,
            "server" => announcement.server = val,
            "usn" => announcement.usn = val,
            "st" | "nt" if announcement.st.is_none() => {
                announcement.st = val;
            }
            _ => {}
        }
    }

    Ok(announcement)
}

pub fn validate_ssdp_location_url(
    location: &str,
    peer_ip: Ipv4Addr,
) -> Result<ValidatedSsdpLocation, ParserError> {
    if classify_ipv4_scope(peer_ip) != SubnetScopeClass::Rfc1918Private {
        return Err(ParserError::SsrfBlocked);
    }

    let trimmed = location.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err(ParserError::SsrfBlocked);
    }

    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '@' || c == '\\' || c == '#')
    {
        return Err(ParserError::SsrfBlocked);
    }

    if trimmed.len() < 8
        || !trimmed
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
    {
        return Err(ParserError::SsrfBlocked);
    }

    let Some(remainder) = trimmed.get(7..) else {
        return Err(ParserError::SsrfBlocked);
    };
    let (authority, raw_path) = match remainder.find('/') {
        Some(idx) => (&remainder[..idx], &remainder[idx..]),
        None => (remainder, "/"),
    };

    if authority.is_empty() {
        return Err(ParserError::SsrfBlocked);
    }

    let (host_str, port) = match authority.split_once(':') {
        Some((h, p_str)) => {
            let parsed_port = p_str.parse::<u16>().map_err(|_| ParserError::SsrfBlocked)?;
            (h, parsed_port)
        }
        None => (authority, 80u16),
    };

    if matches!(port, 0 | 21 | 22 | 23 | 25 | 53 | 135 | 137 | 139 | 445 | 3389) {
        return Err(ParserError::SsrfBlocked);
    }

    let url_ip = host_str
        .parse::<Ipv4Addr>()
        .map_err(|_| ParserError::SsrfBlocked)?;

    if classify_ipv4_scope(url_ip) != SubnetScopeClass::Rfc1918Private || url_ip != peer_ip {
        return Err(ParserError::SsrfBlocked);
    }

    let safe_path = if raw_path.starts_with('/') && !raw_path.contains("..") {
        raw_path.to_owned()
    } else {
        return Err(ParserError::SsrfBlocked)
    };

    Ok(ValidatedSsdpLocation {
        host_ip: url_ip,
        port,
        path: safe_path,
    })
}

pub(crate) fn unescape_basic_xml_entities(input: &str) -> String {
    input
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

pub(crate) fn extract_xml_local_tag_value(xml_text: &str, local_tag: &str) -> Option<String> {
    let direct_open = format!("<{local_tag}>");
    let direct_close = format!("</{local_tag}>");
    if let Some(start_idx) = xml_text.find(&direct_open) {
        let content_start = start_idx + direct_open.len();
        if let Some(end_rel) = xml_text[content_start..].find(&direct_close) {
            let raw_inner = &xml_text[content_start..content_start + end_rel];
            if !raw_inner.contains('<') && !raw_inner.contains('>') {
                return sanitize_lan_text(&unescaped_trimmed(raw_inner));
            }
        }
    }

    let ns_suffix = format!(":{local_tag}>");
    let mut search_from = 0usize;
    while let Some(rel_idx) = xml_text[search_from..].find(&ns_suffix) {
        let suffix_pos = search_from + rel_idx;
        if let Some(open_lt_rel) = xml_text[..suffix_pos].rfind('<') {
            let prefix_slice = &xml_text[open_lt_rel + 1..suffix_pos];
            if !prefix_slice.is_empty()
                && !prefix_slice.starts_with('/')
                && prefix_slice
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                let content_start = suffix_pos + ns_suffix.len();
                let close_tag = format!("</{prefix_slice}:{local_tag}>");
                if let Some(end_rel) = xml_text[content_start..].find(&close_tag) {
                    let raw_inner = &xml_text[content_start..content_start + end_rel];
                    if !raw_inner.contains('<') && !raw_inner.contains('>') {
                        return sanitize_lan_text(&unescaped_trimmed(raw_inner));
                    }
                }
            }
        }
        search_from = suffix_pos + ns_suffix.len();
    }

    None
}

fn unescaped_trimmed(raw: &str) -> String {
    unescape_basic_xml_entities(raw.trim())
}

pub(crate) fn validate_safe_xml_envelope(xml_bytes: &[u8]) -> Result<String, ParserError> {
    if xml_bytes.is_empty() {
        return Err(ParserError::MalformedXml);
    }
    if xml_bytes.len() > MAX_UPNP_XML_BYTES {
        return Err(ParserError::XmlOversized);
    }

    let text = String::from_utf8_lossy(xml_bytes).into_owned();
    let upper = text.to_ascii_uppercase();

    if upper.contains("<!DOCTYPE") || upper.contains("<!ENTITY") {
        return Err(ParserError::XmlExternalEntityBlocked);
    }

    if !text.contains('<') || !text.contains('>') {
        return Err(ParserError::MalformedXml);
    }

    Ok(text)
}

pub fn parse_upnp_device_xml(xml_bytes: &[u8]) -> Result<UpnpDeviceMetadata, ParserError> {
    let text = validate_safe_xml_envelope(xml_bytes)?;

    Ok(UpnpDeviceMetadata {
        friendly_name: extract_xml_local_tag_value(&text, "friendlyName"),
        manufacturer: extract_xml_local_tag_value(&text, "manufacturer"),
        model_name: extract_xml_local_tag_value(&text, "modelName"),
        device_type: extract_xml_local_tag_value(&text, "deviceType"),
    })
}

pub fn build_nbns_node_status_query(transaction_id: u16) -> [u8; 50] {
    let tid = transaction_id.to_be_bytes();
    [
        tid[0], tid[1], 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, b'C',
        b'K', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A',
        b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A',
        b'A', 0x00, 0x00, 0x21, 0x00, 0x01,
    ]
}

pub fn parse_nbns_node_status_response(packet: &[u8]) -> Result<NbnsHostRecord, ParserError> {
    if packet.len() < 57 {
        return Err(ParserError::PacketTooShort);
    }
    if packet.len() > MAX_NBNS_PACKET_BYTES {
        return Err(ParserError::PacketTooLarge);
    }

    let ancount = u16::from_be_bytes([packet[6], packet[7]]);
    if ancount == 0 {
        return Err(ParserError::MalformedHeader);
    }

    let (_, after_name) = decode_dns_name(packet, 12)?;
    if after_name + 11 > packet.len() {
        return Err(ParserError::MalformedHeader);
    }

    let rtype = u16::from_be_bytes([packet[after_name], packet[after_name + 1]]);
    if rtype != 0x0021 {
        return Err(ParserError::MalformedHeader);
    }

    let rdlength = u16::from_be_bytes([packet[after_name + 8], packet[after_name + 9]]) as usize;
    let rdata_start = after_name + 10;
    if rdata_start + rdlength > packet.len() || rdlength < 1 {
        return Err(ParserError::MalformedHeader);
    }

    let num_names = (packet[rdata_start] as usize).min(32);
    let mut entry_offset = rdata_start + 1;
    let mut record = NbnsHostRecord::default();

    for _ in 0..num_names {
        if entry_offset + 18 > packet.len() || entry_offset + 18 > rdata_start + rdlength {
            break;
        }

        let raw_name = &packet[entry_offset..entry_offset + 15];
        let suffix = packet[entry_offset + 15];
        let flags = u16::from_be_bytes([packet[entry_offset + 16], packet[entry_offset + 17]]);
        let is_group = (flags & 0x8000) != 0;

        if let Some(clean) = sanitize_lan_bytes(raw_name) {
            if !is_group && (suffix == 0x00 || suffix == 0x20) && record.workstation_name.is_none()
            {
                record.workstation_name = Some(clean);
            } else if is_group && suffix == 0x00 && record.group_name.is_none() {
                record.group_name = Some(clean);
            }
        }

        entry_offset += 18;
    }

    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mdns_parser_rejects_self_and_cyclic_compression_loops_and_oversized_packets() {
        let mut self_loop_pkt = vec![
            0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C,
            0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x04, 192, 168, 1, 10,
        ];
        assert_eq!(
            parse_mdns_packet(&self_loop_pkt),
            Err(ParserError::CompressionLoopOrOutOfBounds)
        );

        self_loop_pkt[12] = 0xC0;
        self_loop_pkt[13] = 0x0E;
        self_loop_pkt[14] = 0xC0;
        self_loop_pkt[15] = 0x0C;
        assert_eq!(
            parse_mdns_packet(&self_loop_pkt),
            Err(ParserError::CompressionLoopOrOutOfBounds)
        );

        let oversized = vec![0u8; MAX_MDNS_PACKET_BYTES + 1];
        assert_eq!(
            parse_mdns_packet(&oversized),
            Err(ParserError::PacketTooLarge)
        );
    }

    #[test]
    fn mdns_parser_extracts_sanitized_hostname_and_txt_metadata() {
        let mut pkt = vec![
            0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        ];
        pkt.push(9);
        pkt.extend_from_slice(b"office-pc");
        pkt.push(5);
        pkt.extend_from_slice(b"local");
        pkt.push(0);
        pkt.extend_from_slice(&[0x00, 0x01, 0x80, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x04]);
        pkt.extend_from_slice(&[192, 168, 1, 55]);

        pkt.extend_from_slice(&[0xC0, 0x0C]);
        pkt.extend_from_slice(&[0x00, 0x10, 0x80, 0x01, 0x00, 0x00, 0x00, 0x78]);
        let txt1 = b"fn=Living\x1b[31m Room TV";
        let txt2 = b"md=Chromecast Ultra";
        let rdata_len = (1 + txt1.len() + 1 + txt2.len()) as u16;
        pkt.extend_from_slice(&rdata_len.to_be_bytes());
        pkt.push(txt1.len() as u8);
        pkt.extend_from_slice(txt1);
        pkt.push(txt2.len() as u8);
        pkt.extend_from_slice(txt2);

        let parsed = parse_mdns_packet(&pkt);
        assert!(parsed.is_ok());
        if let Ok(rec) = parsed {
            assert_eq!(rec.hostname.as_deref(), Some("office-pc"));
            assert_eq!(rec.friendly_name.as_deref(), Some("Living Room TV"));
            assert_eq!(rec.model_hint.as_deref(), Some("Chromecast Ultra"));
            assert_eq!(rec.ipv4_addresses, vec![Ipv4Addr::new(192, 168, 1, 55)]);
        }
    }

    #[test]
    fn ssdp_anti_ssrf_validator_enforces_exact_peer_rfc1918_and_blocks_xxe() {
        let peer = Ipv4Addr::new(192, 168, 1, 44);

        let valid =
            validate_ssdp_location_url("http://192.168.1.44:8008/ssdp/device-desc.xml", peer);
        assert!(valid.is_ok());

        assert_eq!(
            validate_ssdp_location_url("http://127.0.0.1:8008/desc.xml", peer),
            Err(ParserError::SsrfBlocked)
        );
        assert_eq!(
            validate_ssdp_location_url("http://192.168.1.1:80/admin.xml", peer),
            Err(ParserError::SsrfBlocked)
        );
        assert_eq!(
            validate_ssdp_location_url("http://8.8.8.8:80/desc.xml", peer),
            Err(ParserError::SsrfBlocked)
        );
        assert_eq!(
            validate_ssdp_location_url("https://192.168.1.44:8008/desc.xml", peer),
            Err(ParserError::SsrfBlocked)
        );
        assert_eq!(
            validate_ssdp_location_url("file:///C:/Windows/System32/drivers/etc/hosts", peer),
            Err(ParserError::SsrfBlocked)
        );
        assert_eq!(
            validate_ssdp_location_url("http://192.168.1.44:445/smb", peer),
            Err(ParserError::SsrfBlocked)
        );

        let xxe_xml = br#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root><friendlyName>&xxe;</friendlyName></root>"#;
        assert_eq!(
            parse_upnp_device_xml(xxe_xml),
            Err(ParserError::XmlExternalEntityBlocked)
        );

        let clean_xml = br#"<?xml version="1.0"?><root><device><friendlyName>AX6000 Router</friendlyName><manufacturer>ASUS</manufacturer><modelName>RT-AX88U</modelName></device></root>"#;
        let meta = parse_upnp_device_xml(clean_xml);
        assert!(meta.is_ok());
        if let Ok(m) = meta {
            assert_eq!(m.friendly_name.as_deref(), Some("AX6000 Router"));
            assert_eq!(m.manufacturer.as_deref(), Some("ASUS"));
            assert_eq!(m.model_name.as_deref(), Some("RT-AX88U"));
        }
    }

    #[test]
    fn nbns_parser_extracts_workstation_name() {
        let mut resp = Vec::new();
        resp.extend_from_slice(&[
            0x12, 0x34, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ]);
        resp.push(0x20);
        resp.extend_from_slice(b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        resp.push(0x00);
        resp.extend_from_slice(&[0x00, 0x21, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 19]);
        resp.push(1);
        resp.extend_from_slice(b" AEGIS-WORKPC  ");
        resp.push(0x00);
        resp.extend_from_slice(&[0x04, 0x00]);

        let parsed = parse_nbns_node_status_response(&resp);
        assert!(parsed.is_ok());
        if let Ok(rec) = parsed {
            assert_eq!(rec.workstation_name.as_deref(), Some("AEGIS-WORKPC"));
        }
    }

    #[test]
    fn dns_a_query_builder_and_response_parser_validate_txid_and_size_bounds() {
        let q = build_dns_a_query(0x4242, "example.com");
        assert!(q.is_ok());
        assert!(build_dns_a_query(0x4242, "").is_err());
        assert!(build_dns_a_query(0x4242, "bad..domain").is_err());

        if let Ok(mut pkt) = q {
            pkt[2] = 0x81;
            pkt[3] = 0x80;
            pkt[6] = 0x00;
            pkt[7] = 0x01;
            pkt.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C]);
            pkt.extend_from_slice(&[0x00, 0x04, 93, 184, 216, 34]);

            let parsed = parse_dns_a_response(&pkt, 0x4242);
            assert_eq!(parsed, Ok(vec![Ipv4Addr::new(93, 184, 216, 34)]));
            assert_eq!(
                parse_dns_a_response(&pkt, 0x9999),
                Err(ParserError::MalformedHeader)
            );
        }

        let oversized = vec![0u8; MAX_DNS_BENCHMARK_PACKET_BYTES + 1];
        assert_eq!(
            parse_dns_a_response(&oversized, 0x4242),
            Err(ParserError::PacketTooLarge)
        );
    }

    #[test]
    fn dns_ptr_query_and_response_extract_router_dhcp_hostname() {
        let query = build_dns_ptr_query(0x7A21, Ipv4Addr::new(192, 168, 1, 45));
        let mut resp = query.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6] = 0x00;
        resp[7] = 0x01;
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&[0x00, 0x0C, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C]);
        let mut rdata = Vec::new();
        rdata.push(11);
        rdata.extend_from_slice(b"living-tv01");
        rdata.push(3);
        rdata.extend_from_slice(b"lan");
        rdata.push(0);
        resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        resp.extend_from_slice(&rdata);

        let parsed = parse_dns_ptr_response(&resp, 0x7A21);
        assert_eq!(parsed, Ok(Some("living-tv01".to_owned())));
    }
}
