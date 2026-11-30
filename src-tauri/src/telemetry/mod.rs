pub mod broker_client;
pub mod geoip;
pub mod isp_monitor;
pub mod socket_table;

use aegis_core::{
    extract_executable_leaf_name, is_critical_system_executable, AppTrafficRow,
    BrokerConnectionStatus, BrokerRequest, BrokerResponse, ManagedWfpRule,
    ProcessConnectionRecord, ProcessEtwCounters, TrafficSnapshotResponse, TransportProtocol,
};
use broker_client::{send_broker_request, BrokerCallOutcome};
use chrono::Utc;
use geoip::LocalGeoIpEngine;
use socket_table::read_live_owned_sockets_and_paths;
use std::collections::HashMap;

const MAX_CONNECTIONS_PER_PROCESS_DISPLAY: usize = 32;

pub fn collect_live_traffic_snapshot(
    geoip_engine: &mut LocalGeoIpEngine,
    persisted_rules: &[ManagedWfpRule],
) -> TrafficSnapshotResponse {
    geoip_engine.try_reload_database();

    let (sockets, mut pid_paths) = read_live_owned_sockets_and_paths();
    let active_socket_count = sockets.len() as u32;

    let mut etw_active = false;
    let mut total_rx_bps = 0u64;
    let mut total_tx_bps = 0u64;
    let mut etw_by_pid: HashMap<u32, ProcessEtwCounters> = HashMap::new();
    let mut active_rules: Vec<ManagedWfpRule> = persisted_rules.to_vec();

    let broker_status = match send_broker_request(&BrokerRequest::GetTrafficSnapshot {}) {
        BrokerCallOutcome::Connected(BrokerResponse::TrafficSnapshot {
            etw_active: broker_etw,
            total_rx_bps: rx_rate,
            total_tx_bps: tx_rate,
            processes,
            ..
        }) => {
            etw_active = broker_etw;
            total_rx_bps = rx_rate;
            total_tx_bps = tx_rate;
            for item in processes {
                etw_by_pid.insert(item.pid, item);
            }
            BrokerConnectionStatus::Connected
        }
        BrokerCallOutcome::Connected(_) => BrokerConnectionStatus::Connected,
        BrokerCallOutcome::AccessDenied => BrokerConnectionStatus::AccessDenied,
        BrokerCallOutcome::Disconnected => BrokerConnectionStatus::Disconnected,
    };

    if broker_status == BrokerConnectionStatus::Connected {
        if let BrokerCallOutcome::Connected(BrokerResponse::ManagedRules { rules }) =
            send_broker_request(&BrokerRequest::ListManagedWfpRules {})
        {
            if !rules.is_empty() || active_rules.is_empty() {
                active_rules = rules;
            }
        }
    }

    for &etw_pid in etw_by_pid.keys() {
        pid_paths
            .entry(etw_pid)
            .or_insert_with(|| socket_table::query_process_executable_path(etw_pid));
    }

    let mut rows_by_pid: HashMap<u32, AppTrafficRow> = HashMap::new();

    for sock in sockets {
        let exe_path = pid_paths.get(&sock.pid).cloned().flatten();
        let entry = rows_by_pid.entry(sock.pid).or_insert_with(|| {
            build_initial_app_row(sock.pid, exe_path, &active_rules, etw_by_pid.get(&sock.pid))
        });

        match sock.protocol {
            TransportProtocol::Tcp => {
                entry.tcp_socket_count = entry.tcp_socket_count.saturating_add(1);
            }
            TransportProtocol::Udp => {
                entry.udp_socket_count = entry.udp_socket_count.saturating_add(1);
            }
        }

        if entry.connections.len() < MAX_CONNECTIONS_PER_PROCESS_DISPLAY {
            let geo = geoip_engine.resolve(sock.remote_ipv4);
            entry.connections.push(ProcessConnectionRecord {
                protocol: sock.protocol,
                local_ipv4: sock.local_ipv4.to_string(),
                local_port: sock.local_port,
                remote_ipv4: sock.remote_ipv4.to_string(),
                remote_port: sock.remote_port,
                tcp_state: sock.state_label.to_owned(),
                geo,
            });
        }
    }

    for (&etw_pid, counters) in &etw_by_pid {
        if rows_by_pid.contains_key(&etw_pid) {
            continue;
        }
        if counters.rx_bps == 0 && counters.tx_bps == 0 && counters.rx_bytes < 1_024 {
            continue;
        }
        let exe_path = pid_paths.get(&etw_pid).cloned().flatten();
        rows_by_pid.insert(
            etw_pid,
            build_initial_app_row(etw_pid, exe_path, &active_rules, Some(counters)),
        );
    }

    let mut apps: Vec<AppTrafficRow> = rows_by_pid.into_values().collect();
    apps.sort_by(|a, b| {
        let rate_a = a.rx_bps.saturating_add(a.tx_bps);
        let rate_b = b.rx_bps.saturating_add(b.tx_bps);
        let socks_a = a.tcp_socket_count.saturating_add(a.udp_socket_count);
        let socks_b = b.tcp_socket_count.saturating_add(b.udp_socket_count);
        rate_b
            .cmp(&rate_a)
            .then_with(|| socks_b.cmp(&socks_a))
            .then_with(|| a.process_name.to_ascii_lowercase().cmp(&b.process_name.to_ascii_lowercase()))
    });

    TrafficSnapshotResponse {
        captured_at_utc: Utc::now().to_rfc3339(),
        broker_status,
        etw_active,
        geoip_db_loaded: geoip_engine.is_loaded(),
        geoip_db_filename: geoip_engine.loaded_filename(),
        geoip_directory_hint: geoip_engine.directory_hint(),
        total_rx_bps,
        total_tx_bps,
        active_socket_count,
        apps,
        managed_rules: active_rules,
    }
}

fn build_initial_app_row(
    pid: u32,
    exe_path: Option<String>,
    active_rules: &[ManagedWfpRule],
    etw: Option<&ProcessEtwCounters>,
) -> AppTrafficRow {
    let process_name = if pid == 4 {
        "System".to_owned()
    } else if let Some(ref p) = exe_path {
        extract_executable_leaf_name(p)
            .unwrap_or("Unknown.exe")
            .to_owned()
    } else {
        format!("Protected Process (PID {pid})")
    };

    let is_protected = match exe_path.as_deref() {
        Some(path) => is_critical_system_executable(path),
        None => true,
    };

    let matched_rule = exe_path.as_deref().and_then(|path| {
        active_rules
            .iter()
            .find(|r| r.executable_path.eq_ignore_ascii_case(path))
    });

    AppTrafficRow {
        row_key: format!("pid_{pid}"),
        pid,
        process_name,
        executable_path: exe_path,
        is_protected_system_app: is_protected,
        is_blocked_by_aegis: matched_rule.is_some(),
        blocked_rule_id: matched_rule.map(|r| r.rule_id.clone()),
        tcp_socket_count: 0,
        udp_socket_count: 0,
        rx_bytes: etw.map(|c| c.rx_bytes).unwrap_or(0),
        tx_bytes: etw.map(|c| c.tx_bytes).unwrap_or(0),
        rx_bps: etw.map(|c| c.rx_bps).unwrap_or(0),
        tx_bps: etw.map(|c| c.tx_bps).unwrap_or(0),
        connections: Vec::new(),
    }
}
