#![forbid(unsafe_code)]

use aegis_core::{
    build_dns_a_query, decode_broker_json_payload, encode_broker_frame,
    extract_upnp_igd_control_endpoints, lookup_oui_vendor, parse_dns_a_response,
    parse_dns_ptr_response, parse_mdns_packet, parse_nbns_node_status_response,
    parse_soap_port_mapping_response, parse_ssdp_headers, parse_upnp_device_xml,
    sanitize_csv_cell, sanitize_lan_bytes, validate_ssdp_location_url, wrap_text_to_width,
    BrokerRequest, BrokerResponse, OfflineMmdbReader, ParserError, MAX_BROKER_FRAME_BYTES,
    MAX_DNS_BENCHMARK_PACKET_BYTES, MAX_LAN_STRING_CHARS, MAX_MDNS_PACKET_BYTES,
    MAX_NBNS_PACKET_BYTES, MAX_SSDP_PACKET_BYTES, MAX_UPNP_XML_BYTES,
};
use std::net::Ipv4Addr;

struct DeterministicPrng {
    state: u64,
}

impl DeterministicPrng {
    fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 { 0xAE61_51A4_2026 } else { seed },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    fn next_u8(&mut self) -> u8 {
        (self.next_u64() & 0xFF) as u8
    }

    fn mutate_buffer(&mut self, seed_slice: &[u8], max_out: usize) -> Vec<u8> {
        let mut buf = seed_slice.to_vec();
        let ops = 1 + self.next_usize(6);

        for _ in 0..ops {
            let mode = self.next_usize(6);
            match mode {
                0 if !buf.is_empty() => {
                    let idx = self.next_usize(buf.len());
                    buf[idx] ^= 1u8 << (self.next_usize(8) as u8);
                }
                1 if !buf.is_empty() => {
                    let idx = self.next_usize(buf.len());
                    buf[idx] = match self.next_usize(6) {
                        0 => 0x00,
                        1 => 0xFF,
                        2 => 0xC0,
                        3 => 0x1B,
                        4 => b'<',
                        _ => b'=',
                    };
                }
                2 if buf.len() < max_out => {
                    let idx = self.next_usize(buf.len() + 1);
                    let extra_len = 1 + self.next_usize(16);
                    for _ in 0..extra_len {
                        if buf.len() >= max_out {
                            break;
                        }
                        let b = self.next_u8();
                        buf.insert(idx.min(buf.len()), b);
                    }
                }
                3 if buf.len() > 1 => {
                    let new_len = self.next_usize(buf.len());
                    buf.truncate(new_len);
                }
                4 if buf.len() >= 2 => {
                    let idx = self.next_usize(buf.len() - 1);
                    buf[idx] = 0xC0;
                    buf[idx + 1] = (self.next_usize(64)) as u8;
                }
                _ => {
                    buf.push(self.next_u8());
                }
            }
        }

        buf
    }
}

fn assert_clean_lan_string(candidate: &str) {
    assert!(candidate.chars().count() <= MAX_LAN_STRING_CHARS);
    assert!(!candidate.chars().any(char::is_control));
}

#[test]
fn handcrafted_adversarial_corpus_enforces_strict_bounds_and_anti_exploit_guards() {
    let mut deep_chain_mdns = vec![
        0x00, 0x00, 0x84, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for i in 0..24usize {
        let next_offset = 12 + ((i + 1) * 2);
        deep_chain_mdns.push(0xC0);
        deep_chain_mdns.push(next_offset as u8);
    }
    deep_chain_mdns.extend_from_slice(&[0x03, b'l', b'a', b'n', 0x00, 0x00, 0x01, 0x00, 0x01]);
    assert_eq!(
        parse_mdns_packet(&deep_chain_mdns),
        Err(ParserError::CompressionLoopOrOutOfBounds)
    );

    let truncated_rdata_mdns = vec![
        0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x04, b'h', b'o',
        b's', b't', 0x00, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x01, 0x00, b'a', b'b',
    ];
    assert_eq!(
        parse_mdns_packet(&truncated_rdata_mdns),
        Err(ParserError::CompressionLoopOrOutOfBounds)
    );

    let peer = Ipv4Addr::new(192, 168, 1, 1);
    for bad_loc in [
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:1900/rootDesc.xml",
        "http://192.168.1.2:1900/rootDesc.xml",
        "http://admin:admin@192.168.1.1:80/desc.xml",
        "http://192.168.1.1:3389/rdp",
        "http://192.168.1.1:80/../../etc/shadow",
        "ftp://192.168.1.1:21/desc.xml",
    ] {
        assert_eq!(
            validate_ssdp_location_url(bad_loc, peer),
            Err(ParserError::SsrfBlocked)
        );
    }

    let billion_laughs = br#"<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;">]><root><modelName>&lol2;</modelName></root>"#;
    assert_eq!(
        parse_upnp_device_xml(billion_laughs),
        Err(ParserError::XmlExternalEntityBlocked)
    );
    assert_eq!(
        parse_soap_port_mapping_response(billion_laughs),
        Err(ParserError::XmlExternalEntityBlocked)
    );
    assert_eq!(
        extract_upnp_igd_control_endpoints(billion_laughs, peer, 1900),
        Err(ParserError::XmlExternalEntityBlocked)
    );

    assert_eq!(
        parse_mdns_packet(&vec![0u8; MAX_MDNS_PACKET_BYTES + 1]),
        Err(ParserError::PacketTooLarge)
    );
    assert_eq!(
        parse_ssdp_headers(&vec![b'A'; MAX_SSDP_PACKET_BYTES + 1]),
        Err(ParserError::PacketTooLarge)
    );
    assert_eq!(
        parse_nbns_node_status_response(&vec![0u8; MAX_NBNS_PACKET_BYTES + 1]),
        Err(ParserError::PacketTooLarge)
    );
    assert_eq!(
        parse_dns_a_response(&vec![0u8; MAX_DNS_BENCHMARK_PACKET_BYTES + 1], 1),
        Err(ParserError::PacketTooLarge)
    );
    assert_eq!(
        parse_upnp_device_xml(&vec![b'<'; MAX_UPNP_XML_BYTES + 1]),
        Err(ParserError::XmlOversized)
    );

    assert!(decode_broker_json_payload::<BrokerRequest>(
        &vec![b'{'; MAX_BROKER_FRAME_BYTES + 1]
    )
    .is_err());
    assert!(decode_broker_json_payload::<BrokerRequest>(
        br#"{"op":"pingStatus","injectedField":true}"#
    )
    .is_err());
}

#[test]
fn deterministic_mutation_fuzzer_stresses_all_parsers_and_sanitizers_without_panics() {
    let mut prng = DeterministicPrng::new(0xAE61_51A4_F022_2026);
    let gw_ip = Ipv4Addr::new(192, 168, 1, 1);

    let mdns_seed: &[u8] = &[
        0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x06, b'r', b'o',
        b'u', b't', b'e', b'r', 0x05, b'l', b'o', b'c', b'a', b'l', 0x00, 0x00, 0x01, 0x80, 0x01,
        0x00, 0x00, 0x00, 0x78, 0x00, 0x04, 192, 168, 1, 1, 0xC0, 0x0C, 0x00, 0x10, 0x80, 0x01,
        0x00, 0x00, 0x00, 0x78, 0x00, 0x0F, 0x0E, b'm', b'd', b'=', b'R', b'o', b'u', b't', b'e',
        b'r', b' ', b'X', b'1', b'0', b'0',
    ];
    let ssdp_seed: &[u8] = b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:1900/igd.xml\r\nSERVER: Linux, UPnP/1.0\r\nST: upnp:rootdevice\r\nUSN: uuid:1234\r\n\r\n";
    let upnp_xml_seed: &[u8] = br#"<?xml version="1.0"?><root><device><friendlyName>Home Gateway</friendlyName><manufacturer>NetGear</manufacturer><modelName>Router X100</modelName><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl/IPConn</controlURL></service></serviceList></device></root>"#;
    let soap_xml_seed: &[u8] = br#"<?xml version="1.0"?><s:Envelope><s:Body><u:GetGenericPortMappingEntryResponse><NewExternalPort>51820</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>51820</NewInternalPort><NewInternalClient>192.168.1.20</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>WireGuard</NewPortMappingDescription><NewLeaseDuration>3600</NewLeaseDuration></u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>"#;
    let nbns_seed: &[u8] = &[
        0x12, 0x34, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x20, b'C', b'K',
        b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A',
        b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A',
        0x00, 0x00, 0x21, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x13, 0x01, b'D', b'E', b'S',
        b'K', b'T', b'O', b'P', b'-', b'P', b'C', b' ', b' ', b' ', b' ', b' ', 0x00, 0x04, 0x00,
    ];
    let dns_seed = {
        let mut q = build_dns_a_query(0x55AA, "example.com").unwrap_or_default();
        q[2] = 0x81;
        q[3] = 0x80;
        q[6] = 0x00;
        q[7] = 0x01;
        q.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 93, 184, 216,
            34,
        ]);
        q
    };
    let broker_seed = encode_broker_frame(&BrokerRequest::BlockAppByPath {
        executable_path: r"C:\Program Files\Example\client.exe".to_owned(),
    })
    .unwrap_or_default();

    for iteration in 0..600usize {
        let m_mdns = prng.mutate_buffer(mdns_seed, 1024);
        if let Ok(rec) = parse_mdns_packet(&m_mdns) {
            if let Some(ref h) = rec.hostname {
                assert_clean_lan_string(h);
            }
            if let Some(ref f) = rec.friendly_name {
                assert_clean_lan_string(f);
            }
            if let Some(ref m) = rec.model_hint {
                assert_clean_lan_string(m);
            }
            for ip in &rec.ipv4_addresses {
                assert!(ip.is_private());
            }
        }

        let m_ssdp = prng.mutate_buffer(ssdp_seed, 1024);
        if let Ok(hdr) = parse_ssdp_headers(&m_ssdp) {
            if let Some(ref loc) = hdr.location {
                assert_clean_lan_string(loc);
                if let Ok(valid_loc) = validate_ssdp_location_url(loc, gw_ip) {
                    assert_eq!(valid_loc.host_ip, gw_ip);
                    assert!(valid_loc.path.starts_with('/'));
                    assert!(!valid_loc.path.contains(".."));
                }
            }
        }

        let m_xml = prng.mutate_buffer(upnp_xml_seed, 1024);
        if let Ok(meta) = parse_upnp_device_xml(&m_xml) {
            if let Some(ref f) = meta.friendly_name {
                assert_clean_lan_string(f);
            }
            if let Some(ref m) = meta.model_name {
                assert_clean_lan_string(m);
            }
        }
        let _ = extract_upnp_igd_control_endpoints(&m_xml, gw_ip, 1900);

        let m_soap = prng.mutate_buffer(soap_xml_seed, 1024);
        if let Ok(Some(mapping)) = parse_soap_port_mapping_response(&m_soap) {
            assert!(mapping.external_port > 0);
            assert_clean_lan_string(&mapping.description);
        }

        let m_nbns = prng.mutate_buffer(nbns_seed, 512);
        if let Ok(nb) = parse_nbns_node_status_response(&m_nbns) {
            if let Some(ref w) = nb.workstation_name {
                assert_clean_lan_string(w);
            }
        }

        let m_dns = prng.mutate_buffer(&dns_seed, 600);
        let _ = parse_dns_a_response(&m_dns, 0x55AA);
        let _ = parse_dns_ptr_response(&m_dns, 0x55AA);

        if broker_seed.len() > 4 {
            let m_broker = prng.mutate_buffer(&broker_seed[4..], 512);
            let _ = decode_broker_json_payload::<BrokerRequest>(&m_broker);
            let _ = decode_broker_json_payload::<BrokerResponse>(&m_broker);
        }

        if let Some(clean) = sanitize_lan_bytes(&m_mdns) {
            assert_clean_lan_string(&clean);
        }

        let raw_text = String::from_utf8_lossy(&m_ssdp);
        let escaped_csv = sanitize_csv_cell(&raw_text);
        assert!(!escaped_csv.contains('\r'));
        assert!(!escaped_csv.contains('\n'));
        let unquoted = escaped_csv.trim_matches('"');
        if let Some(first) = unquoted.chars().next() {
            assert!(!matches!(first, '=' | '+' | '-' | '@' | '\t' | '\r'));
        }

        let wrapped = wrap_text_to_width(&raw_text, 48);
        for line in &wrapped {
            assert!(line.chars().count() <= 48);
        }

        if iteration % 25 == 0 {
            let _ = OfflineMmdbReader::from_bytes(m_mdns);
            let _ = lookup_oui_vendor(&raw_text);
        }
    }
}
