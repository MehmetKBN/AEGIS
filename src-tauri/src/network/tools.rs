use crate::network::icmp::icmp_echo_with_ttl;
use crate::telemetry::geoip::LocalGeoIpEngine;
use aegis_core::{
    build_dns_a_query, build_wake_on_lan_magic_packet, classify_ipv4_scope,
    compute_directed_broadcast_ipv4, parse_dns_a_response, parse_unicast_mac_octets,
    DnsBenchmarkResponse, DnsResolverBenchmarkRow, IpcError, IpcResult, SendWakeOnLanResponse,
    SubnetScopeClass, TracerouteHopRecord, TracerouteResponse, MAX_DNS_BENCHMARK_PACKET_BYTES,
};
use chrono::Utc;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub const MAX_TRACEROUTE_HOPS: u8 = 20;
const TRACEROUTE_HOP_TIMEOUT_MS: u32 = 850;
const DNS_PROBE_DOMAINS: &[&str] = &["example.com", "cloudflare.com", "microsoft.com"];

pub fn execute_wake_on_lan(
    host_ip: Ipv4Addr,
    prefix_len: u8,
    mac_address: &str,
) -> IpcResult<SendWakeOnLanResponse> {
    if classify_ipv4_scope(host_ip) != SubnetScopeClass::Rfc1918Private {
        return Err(IpcError::sandbox_restricted());
    }

    let magic_packet = build_wake_on_lan_magic_packet(mac_address)?;
    let octets = parse_unicast_mac_octets(mac_address)?;
    let normalized_mac = format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        octets[0], octets[1], octets[2], octets[3], octets[4], octets[5]
    );
    let directed_bcast =
        compute_directed_broadcast_ipv4(host_ip, prefix_len).ok_or_else(IpcError::sandbox_restricted)?;

    let sock = UdpSocket::bind(SocketAddrV4::new(host_ip, 0))
        .map_err(|_| IpcError::internal_failure())?;
    sock.set_broadcast(true)
        .map_err(|_| IpcError::internal_failure())?;
    let _ = sock.set_write_timeout(Some(Duration::from_millis(500)));

    let sent_directed = sock
        .send_to(&magic_packet, SocketAddrV4::new(directed_bcast, 9))
        .map_err(|_| IpcError::internal_failure())?;
    let _ = sock.send_to(&magic_packet, SocketAddrV4::new(Ipv4Addr::BROADCAST, 9));

    Ok(SendWakeOnLanResponse {
        mac_address: normalized_mac,
        directed_broadcast_ipv4: directed_bcast.to_string(),
        bytes_sent: u32::try_from(sent_directed).unwrap_or(102),
        sent_at_utc: Utc::now().to_rfc3339(),
    })
}

pub fn execute_visual_traceroute(
    target_ip: Ipv4Addr,
    geoip_engine: &LocalGeoIpEngine,
    cancel_flag: &AtomicBool,
) -> TracerouteResponse {
    let mut hops = Vec::with_capacity(usize::from(MAX_TRACEROUTE_HOPS));
    let mut reached_target = false;
    let mut cancelled = false;

    for ttl in 1..=MAX_TRACEROUTE_HOPS {
        if cancel_flag.load(Ordering::Relaxed) {
            cancelled = true;
            break;
        }

        if let Some(outcome) = icmp_echo_with_ttl(target_ip, ttl, TRACEROUTE_HOP_TIMEOUT_MS) {
            let geo = geoip_engine.resolve(outcome.responder_ip);
            let hit = outcome.reached_target || outcome.responder_ip == target_ip;
            hops.push(TracerouteHopRecord {
                hop: ttl,
                responder_ipv4: Some(outcome.responder_ip.to_string()),
                latency_ms: Some(outcome.rtt_ms.max(1)),
                timed_out: false,
                reached_target: hit,
                geo: Some(geo),
            });
            if hit {
                reached_target = true;
                break;
            }
        } else {
            hops.push(TracerouteHopRecord {
                hop: ttl,
                responder_ipv4: None,
                latency_ms: None,
                timed_out: true,
                reached_target: false,
                geo: None,
            });
        }
    }

    TracerouteResponse {
        target_ipv4: target_ip.to_string(),
        completed: !cancelled,
        cancelled,
        reached_target,
        hops,
    }
}

fn measure_single_dns_resolver(
    bind_ip: Ipv4Addr,
    resolver_name: &str,
    resolver_ip: Ipv4Addr,
    is_local_gateway: bool,
    base_txid: u16,
) -> DnsResolverBenchmarkRow {
    let mut samples_ms: Vec<u32> = Vec::with_capacity(DNS_PROBE_DOMAINS.len());
    let probes_sent = DNS_PROBE_DOMAINS.len() as u32;

    if let Ok(sock) = UdpSocket::bind(SocketAddrV4::new(bind_ip, 0)) {
        let _ = sock.set_read_timeout(Some(Duration::from_millis(750)));
        let _ = sock.set_write_timeout(Some(Duration::from_millis(500)));
        let target_addr = SocketAddrV4::new(resolver_ip, 53);

        for (idx, domain) in DNS_PROBE_DOMAINS.iter().enumerate() {
            let txid = base_txid.wrapping_add(idx as u16);
            let Ok(query_pkt) = build_dns_a_query(txid, domain) else {
                continue;
            };
            let start = Instant::now();
            if sock.send_to(&query_pkt, target_addr).is_err() {
                continue;
            }

            let mut recv_buf = [0u8; MAX_DNS_BENCHMARK_PACKET_BYTES];
            if let Ok((len, sender)) = sock.recv_from(&mut recv_buf) {
                let SocketAddr::V4(sender_v4) = sender else {
                    continue;
                };
                if *sender_v4.ip() != resolver_ip {
                    continue;
                }
                if parse_dns_a_response(&recv_buf[..len], txid).is_ok() {
                    let elapsed_ms =
                        u32::try_from(start.elapsed().as_millis()).unwrap_or(750).max(1);
                    samples_ms.push(elapsed_ms);
                }
            }
        }
    }

    let probes_succeeded = samples_ms.len() as u32;
    let (min_ms, avg_ms, max_ms) = if samples_ms.is_empty() {
        (None, None, None)
    } else {
        let min_val = samples_ms.iter().copied().min();
        let max_val = samples_ms.iter().copied().max();
        let sum: u32 = samples_ms.iter().sum();
        let avg_val = Some(sum / probes_succeeded.max(1));
        (min_val, avg_val, max_val)
    };

    DnsResolverBenchmarkRow {
        resolver_name: resolver_name.to_owned(),
        resolver_ipv4: resolver_ip.to_string(),
        is_local_gateway,
        probes_sent,
        probes_succeeded,
        min_ms,
        avg_ms,
        max_ms,
        rank: None,
    }
}

pub fn execute_dns_benchmark(
    local_ip: Option<Ipv4Addr>,
    gateway_ip: Option<Ipv4Addr>,
) -> DnsBenchmarkResponse {
    let bind_ip = local_ip.unwrap_or(Ipv4Addr::UNSPECIFIED);
    let mut resolvers = Vec::with_capacity(4);

    if let Some(gw_ip) = gateway_ip.filter(|ip| ip.is_private()) {
        resolvers.push(measure_single_dns_resolver(
            bind_ip,
            "Local Router / Gateway DNS",
            gw_ip,
            true,
            0x7100,
        ));
    }

    resolvers.push(measure_single_dns_resolver(
        bind_ip,
        "Cloudflare (1.1.1.1)",
        Ipv4Addr::new(1, 1, 1, 1),
        false,
        0x7200,
    ));
    resolvers.push(measure_single_dns_resolver(
        bind_ip,
        "Quad9 Security (9.9.9.9)",
        Ipv4Addr::new(9, 9, 9, 9),
        false,
        0x7300,
    ));
    resolvers.push(measure_single_dns_resolver(
        bind_ip,
        "Google Public DNS (8.8.8.8)",
        Ipv4Addr::new(8, 8, 8, 8),
        false,
        0x7400,
    ));

    let mut ranked_indices: Vec<usize> = resolvers
        .iter()
        .enumerate()
        .filter(|(_, r)| r.probes_succeeded > 0 && r.avg_ms.is_some())
        .map(|(i, _)| i)
        .collect();

    ranked_indices.sort_by(|&a, &b| {
        let avg_a = resolvers[a].avg_ms.unwrap_or(u32::MAX);
        let avg_b = resolvers[b].avg_ms.unwrap_or(u32::MAX);
        avg_a
            .cmp(&avg_b)
            .then_with(|| resolvers[b].probes_succeeded.cmp(&resolvers[a].probes_succeeded))
    });

    for (rank_pos, &res_idx) in ranked_indices.iter().enumerate() {
        resolvers[res_idx].rank = Some((rank_pos + 1) as u32);
    }

    let recommended_resolver = ranked_indices.first().map(|&idx| {
        format!(
            "{} ({} ms avg)",
            resolvers[idx].resolver_name,
            resolvers[idx].avg_ms.unwrap_or(0)
        )
    });

    DnsBenchmarkResponse {
        measured_at_utc: Utc::now().to_rfc3339(),
        recommended_resolver,
        resolvers,
    }
}
