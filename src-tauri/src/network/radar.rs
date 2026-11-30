use crate::network::{combine_manufacturer_and_model, read_http_response_bounded};
use aegis_core::{
    build_soap_get_port_mapping_request, build_ssdp_msearch_payload, classify_ipv4_scope,
    extract_upnp_igd_control_endpoints, is_same_bounded_subnet, parse_soap_port_mapping_response,
    parse_ssdp_headers, parse_upnp_device_xml, validate_ssdp_location_url,
    DiscoveredDeviceRecord, OpenPortFinding, PortAuditSpec, SubnetScopeClass,
    UpnpPortMappingRecord, ValidatedUpnpControlEndpoint, DEFENSIVE_AUDIT_PORTS,
    MAX_UPNP_PORT_MAPPINGS, MAX_UPNP_XML_BYTES,
};
use std::collections::HashMap;
use std::io::Write;
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_PORT_AUDIT_CONCURRENCY: usize = 16;
const PORT_AUDIT_CONNECT_TIMEOUT_MS: u64 = 400;
const UPNP_WALL_CLOCK_DEADLINE_MS: u64 = 2_000;

fn fetch_gateway_xml_body(
    gateway_ip: Ipv4Addr,
    location_url: &str,
    cancel_flag: &AtomicBool,
) -> Option<(u16, Vec<u8>)> {
    if cancel_flag.load(Ordering::Relaxed) {
        return None;
    }
    let validated = validate_ssdp_location_url(location_url, gateway_ip).ok()?;
    let target = SocketAddr::V4(SocketAddrV4::new(validated.host_ip, validated.port));
    let deadline = Instant::now() + Duration::from_millis(UPNP_WALL_CLOCK_DEADLINE_MS);

    let mut stream = TcpStream::connect_timeout(&target, Duration::from_millis(800)).ok()?;
    let _ = stream.set_write_timeout(Some(Duration::from_millis(600)));

    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\nAccept: text/xml, application/xml\r\n\r\n",
        validated.path, validated.host_ip, validated.port
    );
    stream.write_all(req.as_bytes()).ok()?;

    let raw =
        read_http_response_bounded(&mut stream, MAX_UPNP_XML_BYTES, deadline, cancel_flag)?;

    let text = String::from_utf8_lossy(&raw);
    let (headers, body) = text.split_once("\r\n\r\n")?;
    let status_line = headers.lines().next()?;
    if !status_line.starts_with("HTTP/1.") || !status_line.contains(" 200 ") {
        return None;
    }

    Some((validated.port, body.as_bytes().to_vec()))
}

fn discover_gateway_igd_endpoints(
    local_ip: Ipv4Addr,
    gateway_ip: Ipv4Addr,
    cancel_flag: &AtomicBool,
) -> (Vec<ValidatedUpnpControlEndpoint>, Option<String>) {
    if classify_ipv4_scope(gateway_ip) != SubnetScopeClass::Rfc1918Private {
        return (Vec::new(), None);
    }

    let mut candidate_locations: Vec<String> = Vec::new();
    let mut discovered_gateway_model: Option<String> = None;

    if let Ok(sock) = UdpSocket::bind(SocketAddrV4::new(local_ip, 0)) {
        let _ = sock.set_read_timeout(Some(Duration::from_millis(120)));
        let _ = sock.set_write_timeout(Some(Duration::from_millis(120)));

        let wan_ip_search = format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: {gateway_ip}:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: urn:schemas-upnp-org:service:WANIPConnection:1\r\n\r\n"
        );
        let _ = sock.send_to(
            wan_ip_search.as_bytes(),
            SocketAddrV4::new(gateway_ip, 1900),
        );
        let _ = sock.send_to(
            build_ssdp_msearch_payload(),
            SocketAddrV4::new(gateway_ip, 1900),
        );
        let _ = sock.send_to(
            wan_ip_search.as_bytes(),
            SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900),
        );

        let deadline = Instant::now() + Duration::from_millis(450);
        let mut buf = [0u8; 4096];

        while Instant::now() < deadline && !cancel_flag.load(Ordering::Relaxed) {
            let Ok((len, sender)) = sock.recv_from(&mut buf) else {
                break;
            };
            let SocketAddr::V4(sender_v4) = sender else {
                continue;
            };
            if *sender_v4.ip() != gateway_ip {
                continue;
            }
            if let Ok(parsed) = parse_ssdp_headers(&buf[..len]) {
                if let Some(loc) = parsed.location {
                    if !candidate_locations.contains(&loc) && candidate_locations.len() < 6 {
                        candidate_locations.push(loc);
                    }
                }
            }
        }
    }

    for loc in candidate_locations {
        if cancel_flag.load(Ordering::Relaxed) {
            return (Vec::new(), discovered_gateway_model);
        }
        if let Some((base_port, xml_body)) = fetch_gateway_xml_body(gateway_ip, &loc, cancel_flag) {
            if discovered_gateway_model.is_none() {
                if let Ok(meta) = parse_upnp_device_xml(&xml_body) {
                    discovered_gateway_model =
                        combine_manufacturer_and_model(meta.manufacturer, meta.model_name);
                }
            }
            if let Ok(endpoints) =
                extract_upnp_igd_control_endpoints(&xml_body, gateway_ip, base_port)
            {
                if !endpoints.is_empty() {
                    return (endpoints, discovered_gateway_model);
                }
            }
        }
    }

    (Vec::new(), discovered_gateway_model)
}

fn query_single_soap_port_mapping(
    endpoint: &ValidatedUpnpControlEndpoint,
    index: u16,
    cancel_flag: &AtomicBool,
) -> Option<UpnpPortMappingRecord> {
    if cancel_flag.load(Ordering::Relaxed) {
        return None;
    }
    let request = build_soap_get_port_mapping_request(endpoint, index).ok()?;
    let target = SocketAddr::V4(SocketAddrV4::new(endpoint.host_ip, endpoint.port));
    let deadline = Instant::now() + Duration::from_millis(UPNP_WALL_CLOCK_DEADLINE_MS);

    let mut stream = TcpStream::connect_timeout(&target, Duration::from_millis(800)).ok()?;
    let _ = stream.set_write_timeout(Some(Duration::from_millis(600)));

    stream.write_all(request.as_bytes()).ok()?;

    let raw =
        read_http_response_bounded(&mut stream, MAX_UPNP_XML_BYTES, deadline, cancel_flag)?;

    let text = String::from_utf8_lossy(&raw);
    let (headers, body) = text.split_once("\r\n\r\n")?;
    let status_line = headers.lines().next()?;
    if !status_line.starts_with("HTTP/1.") || !status_line.contains(" 200 ") {
        return None;
    }

    parse_soap_port_mapping_response(body.as_bytes())
        .ok()
        .flatten()
}

pub fn audit_gateway_upnp_port_mappings(
    local_ip: Ipv4Addr,
    gateway_ip: Ipv4Addr,
    cancel_flag: &AtomicBool,
) -> (Vec<UpnpPortMappingRecord>, Option<String>) {
    let (endpoints, gateway_model) =
        discover_gateway_igd_endpoints(local_ip, gateway_ip, cancel_flag);
    let Some(primary_endpoint) = endpoints.first() else {
        return (Vec::new(), gateway_model);
    };

    let mut mappings = Vec::new();
    for idx in 0..MAX_UPNP_PORT_MAPPINGS {
        if cancel_flag.load(Ordering::Relaxed) {
            break;
        }
        match query_single_soap_port_mapping(primary_endpoint, idx as u16, cancel_flag) {
            Some(entry) => mappings.push(entry),
            None => break,
        }
    }

    (mappings, gateway_model)
}

#[derive(Clone)]
struct PortProbeTask {
    device_id: String,
    target_ip: Ipv4Addr,
    spec: &'static PortAuditSpec,
}

pub fn audit_lan_open_ports(
    host_ip: Ipv4Addr,
    prefix_len: u8,
    devices: &[DiscoveredDeviceRecord],
    cancel_flag: &AtomicBool,
) -> HashMap<String, Vec<OpenPortFinding>> {
    if classify_ipv4_scope(host_ip) != SubnetScopeClass::Rfc1918Private {
        return HashMap::new();
    }

    let mut tasks: Vec<PortProbeTask> = Vec::new();
    for dev in devices {
        if !dev.is_online {
            continue;
        }
        let Ok(target_ip) = dev.ipv4_address.parse::<Ipv4Addr>() else {
            continue;
        };
        if !is_same_bounded_subnet(host_ip, prefix_len, target_ip) {
            continue;
        }
        for spec in DEFENSIVE_AUDIT_PORTS {
            tasks.push(PortProbeTask {
                device_id: dev.id.clone(),
                target_ip,
                spec,
            });
        }
    }

    if tasks.is_empty() {
        return HashMap::new();
    }

    let shared_tasks = Arc::new(tasks);
    let next_idx = Arc::new(AtomicUsize::new(0));
    let results: Arc<Mutex<HashMap<String, Vec<OpenPortFinding>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let worker_count = MAX_PORT_AUDIT_CONCURRENCY.min(shared_tasks.len().max(1));
    let mut handles = Vec::with_capacity(worker_count);

    for _ in 0..worker_count {
        let tasks_ref = Arc::clone(&shared_tasks);
        let idx_ref = Arc::clone(&next_idx);
        let results_ref = Arc::clone(&results);
        let local_cancel = cancel_flag.load(Ordering::Relaxed);
        if local_cancel {
            break;
        }

        handles.push(std::thread::spawn(move || {
            let timeout = Duration::from_millis(PORT_AUDIT_CONNECT_TIMEOUT_MS);
            loop {
                let idx = idx_ref.fetch_add(1, Ordering::Relaxed);
                if idx >= tasks_ref.len() {
                    break;
                }
                let item = &tasks_ref[idx];
                let sock_addr = SocketAddr::V4(SocketAddrV4::new(item.target_ip, item.spec.port));
                if let Ok(stream) = TcpStream::connect_timeout(&sock_addr, timeout) {
                    let _ = stream.shutdown(Shutdown::Both);
                    if let Ok(mut guard) = results_ref.lock() {
                        guard
                            .entry(item.device_id.clone())
                            .or_default()
                            .push(OpenPortFinding {
                                port: item.spec.port,
                                service_name: item.spec.service_name.to_owned(),
                                severity: item.spec.severity,
                                risk_summary: item.spec.risk_summary.to_owned(),
                            });
                    }
                }
            }
        }));
    }

    for handle in handles {
        let _ = handle.join();
    }

    let mut final_map = results.lock().map(|g| g.clone()).unwrap_or_default();
    for findings in final_map.values_mut() {
        findings.sort_by_key(|f| f.port);
    }

    final_map
}
