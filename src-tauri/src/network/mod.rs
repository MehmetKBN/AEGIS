pub mod icmp;
pub mod radar;
pub mod tools;

use crate::security::net_env::{
    read_interface_neighbor_table, read_local_adapter_identity, read_local_dns_hostname,
};
use aegis_core::{
    build_dns_ptr_query, build_mdns_services_query, build_nbns_node_status_query,
    build_ssdp_msearch_payload, classify_device_category, classify_ipv4_scope,
    enumerate_bounded_scan_targets, is_generic_placeholder_name, lookup_oui_vendor,
    parse_dns_ptr_response, parse_mdns_packet, parse_nbns_node_status_response,
    parse_ssdp_headers, parse_upnp_device_xml, sanitize_lan_text, validate_ssdp_location_url,
    DeviceCategory, IpcError, ScanPhase, ScanProgressPayload, SubnetScopeClass, MAX_UPNP_XML_BYTES,
};
use icmp::probe_host_icmp_echo;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_CONCURRENT_ICMP_WORKERS: usize = 24;
const ICMP_SWEEP_TIMEOUT_MS: u32 = 280;

#[derive(Debug, Clone)]
pub struct RawDiscoveredDeviceInput {
    pub mac_address: String,
    pub ipv4_address: String,
    pub hostname: Option<String>,
    pub vendor_oui: Option<String>,
    pub auto_category: DeviceCategory,
    pub services: Vec<String>,
    pub upnp_model: Option<String>,
    pub is_gateway: bool,
    pub is_this_host: bool,
    pub latency_ms: Option<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct DiscoveryScanControl {
    cancel_flag: Arc<AtomicBool>,
    is_scanning: Arc<AtomicBool>,
}

impl DiscoveryScanControl {
    pub fn new() -> Self {
        Self {
            cancel_flag: Arc::new(AtomicBool::new(false)),
            is_scanning: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn try_begin_scan(&self) -> Option<Arc<AtomicBool>> {
        if self
            .is_scanning
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            self.cancel_flag.store(false, Ordering::SeqCst);
            Some(Arc::clone(&self.cancel_flag))
        } else {
            None
        }
    }

    pub fn finish_scan(&self) {
        self.is_scanning.store(false, Ordering::SeqCst);
    }

    pub fn cancel_active_scan(&self) {
        self.cancel_flag.store(true, Ordering::SeqCst);
    }

    pub fn is_scanning(&self) -> bool {
        self.is_scanning.load(Ordering::SeqCst)
    }
}

#[derive(Debug, Clone, Default)]
struct HostProtocolEnrichment {
    hostname: Option<String>,
    friendly_name: Option<String>,
    upnp_model: Option<String>,
    services: Vec<String>,
}

impl HostProtocolEnrichment {
    fn merge_service(&mut self, svc: String) {
        if self.services.len() < 12
            && !self
                .services
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(&svc))
        {
            self.services.push(svc);
        }
    }
}

fn query_mdns_enrichment(
    local_ip: Ipv4Addr,
    live_hosts: &[Ipv4Addr],
    cancel_flag: &AtomicBool,
    enrichment_map: &mut HashMap<Ipv4Addr, HostProtocolEnrichment>,
) {
    if cancel_flag.load(Ordering::Relaxed) {
        return;
    }

    let bind_addr = SocketAddrV4::new(local_ip, 0);
    let Ok(sock) = UdpSocket::bind(bind_addr) else {
        return;
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(120)));
    let _ = sock.set_write_timeout(Some(Duration::from_millis(150)));
    let _ = sock.set_multicast_loop_v4(false);

    let query = build_mdns_services_query();
    let mcast_target = SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 251), 5353);
    let _ = sock.send_to(&query, mcast_target);

    for &ip in live_hosts.iter().take(48) {
        if cancel_flag.load(Ordering::Relaxed) {
            return;
        }
        let _ = sock.send_to(&query, SocketAddrV4::new(ip, 5353));
    }

    let deadline = Instant::now() + Duration::from_millis(450);
    let mut recv_buf = [0u8; 4096];

    while Instant::now() < deadline && !cancel_flag.load(Ordering::Relaxed) {
        let Ok((len, sender)) = sock.recv_from(&mut recv_buf) else {
            break;
        };
        let SocketAddr::V4(sender_v4) = sender else {
            continue;
        };
        let peer_ip = *sender_v4.ip();
        if classify_ipv4_scope(peer_ip) != SubnetScopeClass::Rfc1918Private {
            continue;
        }

        if let Ok(parsed) = parse_mdns_packet(&recv_buf[..len]) {
            let entry = enrichment_map.entry(peer_ip).or_default();
            if entry.hostname.is_none() {
                entry.hostname = parsed.hostname;
            }
            if entry.friendly_name.is_none() {
                entry.friendly_name = parsed
                    .friendly_name
                    .filter(|name| !is_generic_placeholder_name(name));
            }
            if entry.upnp_model.is_none() {
                entry.upnp_model = parsed
                    .model_hint
                    .filter(|model| !is_generic_placeholder_name(model));
            }
            for svc in parsed.services {
                entry.merge_service(svc);
            }
        }
    }
}

pub(crate) fn combine_manufacturer_and_model(
    manufacturer: Option<String>,
    model_name: Option<String>,
) -> Option<String> {
    let clean_mfg = manufacturer
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !is_generic_placeholder_name(s));
    let clean_mdl = model_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !is_generic_placeholder_name(s));

    match (clean_mfg, clean_mdl) {
        (Some(mfg), Some(mdl)) => {
            if mdl.to_ascii_lowercase().starts_with(&mfg.to_ascii_lowercase()) {
                sanitize_lan_text(mdl)
            } else {
                sanitize_lan_text(&format!("{mfg} {mdl}"))
            }
        }
        (None, Some(mdl)) => sanitize_lan_text(mdl),
        (Some(mfg), None) => sanitize_lan_text(mfg),
        (None, None) => None,
    }
}

const HTTP_WALL_CLOCK_DEADLINE_MS: u64 = 2_000;

fn http_content_length_complete(raw: &[u8]) -> bool {
    let Some(hdr_idx) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let Ok(hdr_str) = std::str::from_utf8(&raw[..hdr_idx]) else {
        return false;
    };
    for line in hdr_str.lines() {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                if let Ok(expected_len) = val.trim().parse::<usize>() {
                    return raw.len() >= hdr_idx + 4 + expected_len;
                }
            }
        }
    }
    false
}

pub(crate) fn read_http_response_bounded(
    stream: &mut TcpStream,
    max_bytes: usize,
    deadline: Instant,
    cancel_flag: &AtomicBool,
) -> Option<Vec<u8>> {
    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];

    loop {
        if cancel_flag.load(Ordering::Relaxed) {
            return None;
        }
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        let remaining = deadline.saturating_duration_since(now);
        let step_timeout = remaining
            .min(Duration::from_millis(150))
            .max(Duration::from_millis(20));
        let _ = stream.set_read_timeout(Some(step_timeout));

        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len().saturating_add(n) > max_bytes {
                    return None;
                }
                raw.extend_from_slice(&chunk[..n]);
                if http_content_length_complete(&raw) {
                    break;
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if Instant::now() >= deadline {
                    return None;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }

    if raw.is_empty() {
        None
    } else {
        Some(raw)
    }
}

fn fetch_safe_ssdp_xml(
    peer_ip: Ipv4Addr,
    location_url: &str,
    cancel_flag: &AtomicBool,
) -> Option<(Option<String>, Option<String>)> {
    if cancel_flag.load(Ordering::Relaxed) {
        return None;
    }
    let validated = validate_ssdp_location_url(location_url, peer_ip).ok()?;
    let target_addr = SocketAddr::V4(SocketAddrV4::new(validated.host_ip, validated.port));
    let deadline = Instant::now() + Duration::from_millis(HTTP_WALL_CLOCK_DEADLINE_MS);

    let mut stream = TcpStream::connect_timeout(&target_addr, Duration::from_millis(800)).ok()?;
    let _ = stream.set_write_timeout(Some(Duration::from_millis(600)));

    let request_bytes = format!(
        "GET {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\nAccept: text/xml, application/xml\r\n\r\n",
        validated.path, validated.host_ip, validated.port
    );
    stream.write_all(request_bytes.as_bytes()).ok()?;

    let raw_response =
        read_http_response_bounded(&mut stream, MAX_UPNP_XML_BYTES, deadline, cancel_flag)?;

    let response_str = String::from_utf8_lossy(&raw_response);
    let (headers, body) = response_str.split_once("\r\n\r\n")?;
    let first_line = headers.lines().next()?;
    if !first_line.starts_with("HTTP/1.") || !first_line.contains(" 200 ") {
        return None;
    }

    let xml_meta = parse_upnp_device_xml(body.as_bytes()).ok()?;
    let combined_model =
        combine_manufacturer_and_model(xml_meta.manufacturer, xml_meta.model_name);
    let clean_friendly = xml_meta
        .friendly_name
        .filter(|fname| !is_generic_placeholder_name(fname));

    Some((clean_friendly, combined_model))
}

fn query_ssdp_enrichment(
    local_ip: Ipv4Addr,
    gateway_ip: Ipv4Addr,
    cancel_flag: &AtomicBool,
    enrichment_map: &mut HashMap<Ipv4Addr, HostProtocolEnrichment>,
) {
    if cancel_flag.load(Ordering::Relaxed) {
        return;
    }

    let bind_addr = SocketAddrV4::new(local_ip, 0);
    let Ok(sock) = UdpSocket::bind(bind_addr) else {
        return;
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(120)));
    let _ = sock.set_write_timeout(Some(Duration::from_millis(150)));

    let msearch = build_ssdp_msearch_payload();
    let _ = sock.send_to(
        msearch,
        SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900),
    );
    if classify_ipv4_scope(gateway_ip) == SubnetScopeClass::Rfc1918Private {
        let _ = sock.send_to(msearch, SocketAddrV4::new(gateway_ip, 1900));
        let igd_msearch = format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: {gateway_ip}:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: urn:schemas-upnp-org:service:WANIPConnection:1\r\n\r\n"
        );
        let root_msearch = format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: {gateway_ip}:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: upnp:rootdevice\r\n\r\n"
        );
        let _ = sock.send_to(igd_msearch.as_bytes(), SocketAddrV4::new(gateway_ip, 1900));
        let _ = sock.send_to(root_msearch.as_bytes(), SocketAddrV4::new(gateway_ip, 1900));
    }

    let deadline = Instant::now() + Duration::from_millis(450);
    let mut recv_buf = [0u8; 4096];
    let mut pending_locations: Vec<(Ipv4Addr, String)> = Vec::new();
    let mut seen_peers: HashSet<Ipv4Addr> = HashSet::new();

    while Instant::now() < deadline && !cancel_flag.load(Ordering::Relaxed) {
        let Ok((len, sender)) = sock.recv_from(&mut recv_buf) else {
            break;
        };
        let SocketAddr::V4(sender_v4) = sender else {
            continue;
        };
        let peer_ip = *sender_v4.ip();
        if classify_ipv4_scope(peer_ip) != SubnetScopeClass::Rfc1918Private {
            continue;
        }

        if let Ok(headers) = parse_ssdp_headers(&recv_buf[..len]) {
            let entry = enrichment_map.entry(peer_ip).or_default();
            if let Some(st) = headers.st {
                entry.merge_service(st);
            }
            if let Some(loc) = headers.location {
                if seen_peers.insert(peer_ip) && pending_locations.len() < 8 {
                    pending_locations.push((peer_ip, loc));
                }
            }
        }
    }

    for (peer_ip, loc) in pending_locations {
        if cancel_flag.load(Ordering::Relaxed) {
            return;
        }
        if let Some((friendly, model)) = fetch_safe_ssdp_xml(peer_ip, &loc, cancel_flag) {
            let entry = enrichment_map.entry(peer_ip).or_default();
            if entry.friendly_name.is_none() && friendly.is_some() {
                entry.friendly_name = friendly;
            }
            if model.is_some() {
                entry.upnp_model = model;
            }
        }
    }
}

fn query_nbns_enrichment(
    local_ip: Ipv4Addr,
    live_hosts: &[Ipv4Addr],
    cancel_flag: &AtomicBool,
    enrichment_map: &mut HashMap<Ipv4Addr, HostProtocolEnrichment>,
) {
    if cancel_flag.load(Ordering::Relaxed) || live_hosts.is_empty() {
        return;
    }

    let bind_addr = SocketAddrV4::new(local_ip, 0);
    let Ok(sock) = UdpSocket::bind(bind_addr) else {
        return;
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(90)));
    let _ = sock.set_write_timeout(Some(Duration::from_millis(100)));

    for (idx, &ip) in live_hosts.iter().take(48).enumerate() {
        if cancel_flag.load(Ordering::Relaxed) {
            return;
        }
        let query = build_nbns_node_status_query((0x4100u16).wrapping_add(idx as u16));
        let _ = sock.send_to(&query, SocketAddrV4::new(ip, 137));
    }

    let deadline = Instant::now() + Duration::from_millis(320);
    let mut recv_buf = [0u8; 1500];

    while Instant::now() < deadline && !cancel_flag.load(Ordering::Relaxed) {
        let Ok((len, sender)) = sock.recv_from(&mut recv_buf) else {
            break;
        };
        let SocketAddr::V4(sender_v4) = sender else {
            continue;
        };
        let peer_ip = *sender_v4.ip();
        if classify_ipv4_scope(peer_ip) != SubnetScopeClass::Rfc1918Private {
            continue;
        }

        if let Ok(nbns) = parse_nbns_node_status_response(&recv_buf[..len]) {
            if let Some(workstation) = nbns.workstation_name {
                let entry = enrichment_map.entry(peer_ip).or_default();
                if entry.hostname.is_none() {
                    entry.hostname = Some(workstation);
                }
                entry.merge_service("NBNS Workstation".to_owned());
            }
        }
    }
}

fn query_local_ptr_enrichment(
    local_ip: Ipv4Addr,
    gateway_ip: Ipv4Addr,
    live_hosts: &[Ipv4Addr],
    cancel_flag: &AtomicBool,
    enrichment_map: &mut HashMap<Ipv4Addr, HostProtocolEnrichment>,
) {
    if cancel_flag.load(Ordering::Relaxed)
        || live_hosts.is_empty()
        || classify_ipv4_scope(gateway_ip) != SubnetScopeClass::Rfc1918Private
    {
        return;
    }

    let bind_addr = SocketAddrV4::new(local_ip, 0);
    let Ok(sock) = UdpSocket::bind(bind_addr) else {
        return;
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(90)));
    let _ = sock.set_write_timeout(Some(Duration::from_millis(90)));

    let resolver_target = SocketAddrV4::new(gateway_ip, 53);
    let mut txid_to_ip: HashMap<u16, Ipv4Addr> = HashMap::new();

    for (idx, &ip) in live_hosts.iter().take(48).enumerate() {
        if cancel_flag.load(Ordering::Relaxed) || ip == local_ip {
            continue;
        }
        if classify_ipv4_scope(ip) != SubnetScopeClass::Rfc1918Private {
            continue;
        }
        let already_named = enrichment_map
            .get(&ip)
            .map(|e| e.hostname.is_some() || e.friendly_name.is_some())
            .unwrap_or(false);
        if already_named {
            continue;
        }

        let txid = (0x6200u16).wrapping_add(idx as u16);
        let query = build_dns_ptr_query(txid, ip);
        if sock.send_to(&query, resolver_target).is_ok() {
            txid_to_ip.insert(txid, ip);
        }
    }

    if txid_to_ip.is_empty() {
        return;
    }

    let deadline = Instant::now() + Duration::from_millis(260);
    let mut recv_buf = [0u8; 1500];

    while Instant::now() < deadline
        && !cancel_flag.load(Ordering::Relaxed)
        && !txid_to_ip.is_empty()
    {
        let Ok((len, sender)) = sock.recv_from(&mut recv_buf) else {
            break;
        };
        let SocketAddr::V4(sender_v4) = sender else {
            continue;
        };
        if *sender_v4.ip() != gateway_ip || len < 12 {
            continue;
        }
        let rx_txid = u16::from_be_bytes([recv_buf[0], recv_buf[1]]);
        let Some(host_ip) = txid_to_ip.remove(&rx_txid) else {
            continue;
        };

        if let Ok(Some(ptr_host)) = parse_dns_ptr_response(&recv_buf[..len], rx_txid) {
            if !is_generic_placeholder_name(&ptr_host) {
                let entry = enrichment_map.entry(host_ip).or_default();
                if entry.hostname.is_none() {
                    entry.hostname = Some(ptr_host);
                }
            }
        }
    }
}

pub fn build_passive_seed_devices(
    interface_guid: &str,
    gateway_ip_str: &str,
    gateway_mac_str: &str,
) -> Vec<RawDiscoveredDeviceInput> {
    let mut seeds = Vec::new();
    let gw_vendor = lookup_oui_vendor(gateway_mac_str).map(str::to_owned);
    seeds.push(RawDiscoveredDeviceInput {
        mac_address: gateway_mac_str.to_ascii_uppercase(),
        ipv4_address: gateway_ip_str.to_owned(),
        hostname: None,
        vendor_oui: gw_vendor,
        auto_category: DeviceCategory::Gateway,
        services: Vec::new(),
        upnp_model: None,
        is_gateway: true,
        is_this_host: false,
        latency_ms: Some(1),
    });

    if let Some((local_ip, _, local_mac)) = read_local_adapter_identity(interface_guid) {
        let local_vendor = lookup_oui_vendor(&local_mac).map(str::to_owned);
        let os_hostname = read_local_dns_hostname().or_else(|| Some("This PC".to_owned()));

        seeds.push(RawDiscoveredDeviceInput {
            mac_address: local_mac,
            ipv4_address: local_ip.to_string(),
            hostname: os_hostname,
            vendor_oui: local_vendor,
            auto_category: DeviceCategory::ThisHost,
            services: Vec::new(),
            upnp_model: None,
            is_gateway: false,
            is_this_host: true,
            latency_ms: Some(0),
        });
    }

    seeds
}

pub fn execute_bounded_lan_discovery<F>(
    scan_id: &str,
    interface_guid: &str,
    gateway_ip: Ipv4Addr,
    gateway_mac: &str,
    cancel_flag: &Arc<AtomicBool>,
    mut on_progress: F,
) -> Result<Vec<RawDiscoveredDeviceInput>, IpcError>
where
    F: FnMut(ScanProgressPayload),
{
    let Some((local_ip, prefix_len, local_mac)) = read_local_adapter_identity(interface_guid)
    else {
        return Err(IpcError::resource_not_ready());
    };

    if classify_ipv4_scope(local_ip) != SubnetScopeClass::Rfc1918Private {
        return Err(IpcError::sandbox_restricted());
    }

    let targets = enumerate_bounded_scan_targets(local_ip, prefix_len);
    if targets.is_empty() {
        return Err(IpcError::sandbox_restricted());
    }

    let total_hosts = targets.len() as u32;
    on_progress(ScanProgressPayload {
        scan_id: scan_id.to_owned(),
        phase: ScanPhase::IcmpSweep,
        probed_hosts: 0,
        total_hosts,
        discovered_count: 2,
    });

    let shared_targets = Arc::new(targets);
    let next_index = Arc::new(AtomicUsize::new(0));
    let probed_counter = Arc::new(AtomicUsize::new(0));
    let latency_results: Arc<Mutex<HashMap<Ipv4Addr, u32>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let worker_count = MAX_CONCURRENT_ICMP_WORKERS.min(shared_targets.len().max(1));
    let mut handles = Vec::with_capacity(worker_count);

    for _ in 0..worker_count {
        let targets_ref = Arc::clone(&shared_targets);
        let index_ref = Arc::clone(&next_index);
        let probed_ref = Arc::clone(&probed_counter);
        let latency_ref = Arc::clone(&latency_results);
        let cancel_ref = Arc::clone(cancel_flag);

        handles.push(std::thread::spawn(move || loop {
            if cancel_ref.load(Ordering::Relaxed) {
                break;
            }
            let idx = index_ref.fetch_add(1, Ordering::Relaxed);
            if idx >= targets_ref.len() {
                break;
            }
            let target_ip = targets_ref[idx];
            if target_ip == local_ip {
                if let Ok(mut map) = latency_ref.lock() {
                    map.insert(target_ip, 0);
                }
            } else if let Some(rtt) = probe_host_icmp_echo(target_ip, ICMP_SWEEP_TIMEOUT_MS) {
                if let Ok(mut map) = latency_ref.lock() {
                    map.insert(target_ip, rtt.max(1));
                }
            }
            probed_ref.fetch_add(1, Ordering::Relaxed);
        }));
    }

    loop {
        let done = probed_counter.load(Ordering::Relaxed);
        let live_now = latency_results
            .lock()
            .map(|m| m.len() as u32)
            .unwrap_or(1)
            .max(2);

        on_progress(ScanProgressPayload {
            scan_id: scan_id.to_owned(),
            phase: ScanPhase::IcmpSweep,
            probed_hosts: (done as u32).min(total_hosts),
            total_hosts,
            discovered_count: live_now,
        });

        if done >= shared_targets.len() || cancel_flag.load(Ordering::Relaxed) {
            break;
        }
        std::thread::sleep(Duration::from_millis(120));
    }

    for handle in handles {
        let _ = handle.join();
    }

    if cancel_flag.load(Ordering::Relaxed) {
        on_progress(ScanProgressPayload {
            scan_id: scan_id.to_owned(),
            phase: ScanPhase::Cancelled,
            probed_hosts: probed_counter.load(Ordering::Relaxed) as u32,
            total_hosts,
            discovered_count: 0,
        });
        return Err(IpcError::sandbox_restricted());
    }

    let latency_map = latency_results
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();

    let mut mac_by_ip: HashMap<Ipv4Addr, String> = HashMap::new();
    for (ip, mac) in read_interface_neighbor_table(interface_guid) {
        if ip.is_private() {
            mac_by_ip.insert(ip, mac);
        }
    }
    mac_by_ip.insert(gateway_ip, gateway_mac.to_ascii_uppercase());
    mac_by_ip.insert(local_ip, local_mac.to_ascii_uppercase());

    let live_ips: Vec<Ipv4Addr> = mac_by_ip.keys().copied().collect();

    on_progress(ScanProgressPayload {
        scan_id: scan_id.to_owned(),
        phase: ScanPhase::ProtocolEnrichment,
        probed_hosts: total_hosts,
        total_hosts,
        discovered_count: live_ips.len() as u32,
    });

    let mut enrichment_map: HashMap<Ipv4Addr, HostProtocolEnrichment> = HashMap::new();
    query_mdns_enrichment(local_ip, &live_ips, cancel_flag, &mut enrichment_map);
    query_ssdp_enrichment(local_ip, gateway_ip, cancel_flag, &mut enrichment_map);
    query_nbns_enrichment(local_ip, &live_ips, cancel_flag, &mut enrichment_map);
    query_local_ptr_enrichment(
        local_ip,
        gateway_ip,
        &live_ips,
        cancel_flag,
        &mut enrichment_map,
    );

    if cancel_flag.load(Ordering::Relaxed) {
        return Err(IpcError::sandbox_restricted());
    }

    let os_hostname = read_local_dns_hostname();

    let mut discovered = Vec::with_capacity(mac_by_ip.len());
    for (ip, mac) in mac_by_ip {
        let is_this_host = ip == local_ip;
        let is_gateway = ip == gateway_ip;
        let vendor = lookup_oui_vendor(&mac).map(str::to_owned);
        let enrichment = enrichment_map.remove(&ip).unwrap_or_default();

        let hostname = if is_this_host {
            os_hostname.clone().or(enrichment.hostname)
        } else {
            enrichment
                .friendly_name
                .or(enrichment.hostname)
                .filter(|h| !is_generic_placeholder_name(h))
        };

        let auto_cat = classify_device_category(
            is_this_host,
            is_gateway,
            vendor.as_deref(),
            hostname.as_deref(),
            enrichment.upnp_model.as_deref(),
            &enrichment.services,
        );

        let rtt = if is_this_host {
            Some(0)
        } else {
            latency_map
                .get(&ip)
                .copied()
                .or_else(|| probe_host_icmp_echo(ip, 250).map(|ms| ms.max(1)))
        };

        discovered.push(RawDiscoveredDeviceInput {
            mac_address: mac,
            ipv4_address: ip.to_string(),
            hostname,
            vendor_oui: vendor,
            auto_category: auto_cat,
            services: enrichment.services,
            upnp_model: enrichment.upnp_model,
            is_gateway,
            is_this_host,
            latency_ms: rtt,
        });
    }

    on_progress(ScanProgressPayload {
        scan_id: scan_id.to_owned(),
        phase: ScanPhase::Completed,
        probed_hosts: total_hosts,
        total_hosts,
        discovered_count: discovered.len() as u32,
    });

    Ok(discovered)
}

#[cfg(test)]
mod tests {
    use super::read_http_response_bounded;
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};

    #[test]
    fn bounded_http_reader_terminates_slow_loris_streams_at_wall_clock_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0");
        assert!(listener.is_ok());
        let Ok(srv) = listener else {
            return;
        };
        let Ok(addr) = srv.local_addr() else {
            return;
        };

        let server_thread = std::thread::spawn(move || {
            if let Ok((mut conn, _)) = srv.accept() {
                for _ in 0..30 {
                    if conn.write_all(b"X").is_err() {
                        break;
                    }
                    let _ = conn.flush();
                    std::thread::sleep(Duration::from_millis(80));
                }
            }
        });

        if let Ok(mut client) = TcpStream::connect(addr) {
            let cancel = AtomicBool::new(false);
            let start = Instant::now();
            let deadline = start + Duration::from_millis(350);
            let res = read_http_response_bounded(&mut client, 65_536, deadline, &cancel);
            assert!(res.is_none());
            assert!(start.elapsed() < Duration::from_millis(900));
        }

        let _ = server_thread.join();
    }
}
