use crate::network::{
    classify_ipv4_scope, is_unicast_mac_str, sanitize_lan_text, SubnetScopeClass,
};
use crate::oui::is_generic_placeholder_name;
use crate::parsers::{
    extract_xml_local_tag_value, validate_safe_xml_envelope, validate_ssdp_location_url,
    ParserError,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;

pub const ARP_CONFIRMATION_THRESHOLD: u8 = 2;
pub const MAX_UPNP_PORT_MAPPINGS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PortRiskSeverity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortAuditSpec {
    pub port: u16,
    pub service_name: &'static str,
    pub risk_summary: &'static str,
    pub severity: PortRiskSeverity,
    pub score_deduction: u8,
    pub max_category_deduction: u8,
}

pub const DEFENSIVE_AUDIT_PORTS: &[PortAuditSpec] = &[
    PortAuditSpec {
        port: 21,
        service_name: "FTP",
        risk_summary: "Unencrypted FTP file transfer exposed on LAN",
        severity: PortRiskSeverity::High,
        score_deduction: 12,
        max_category_deduction: 24,
    },
    PortAuditSpec {
        port: 22,
        service_name: "SSH",
        risk_summary: "SSH administrative shell listening on LAN",
        severity: PortRiskSeverity::Low,
        score_deduction: 2,
        max_category_deduction: 6,
    },
    PortAuditSpec {
        port: 23,
        service_name: "Telnet",
        risk_summary: "Cleartext Telnet shell exposed (high credential interception risk)",
        severity: PortRiskSeverity::Critical,
        score_deduction: 20,
        max_category_deduction: 40,
    },
    PortAuditSpec {
        port: 80,
        service_name: "HTTP",
        risk_summary: "Unencrypted HTTP web interface",
        severity: PortRiskSeverity::Low,
        score_deduction: 3,
        max_category_deduction: 6,
    },
    PortAuditSpec {
        port: 139,
        service_name: "NetBIOS",
        risk_summary: "Legacy NetBIOS session service exposed",
        severity: PortRiskSeverity::Medium,
        score_deduction: 6,
        max_category_deduction: 12,
    },
    PortAuditSpec {
        port: 445,
        service_name: "SMB",
        risk_summary: "SMB file sharing port reachable across local subnet",
        severity: PortRiskSeverity::High,
        score_deduction: 10,
        max_category_deduction: 20,
    },
    PortAuditSpec {
        port: 554,
        service_name: "RTSP",
        risk_summary: "Camera or media RTSP stream exposed on LAN",
        severity: PortRiskSeverity::Medium,
        score_deduction: 6,
        max_category_deduction: 12,
    },
    PortAuditSpec {
        port: 1900,
        service_name: "UPnP",
        risk_summary: "TCP UPnP listener active",
        severity: PortRiskSeverity::Low,
        score_deduction: 2,
        max_category_deduction: 4,
    },
    PortAuditSpec {
        port: 3389,
        service_name: "RDP",
        risk_summary: "Windows Remote Desktop (RDP) exposed to LAN peers",
        severity: PortRiskSeverity::High,
        score_deduction: 15,
        max_category_deduction: 30,
    },
    PortAuditSpec {
        port: 5900,
        service_name: "VNC",
        risk_summary: "VNC remote desktop port exposed to LAN peers",
        severity: PortRiskSeverity::High,
        score_deduction: 15,
        max_category_deduction: 30,
    },
    PortAuditSpec {
        port: 8080,
        service_name: "HTTP-Alt",
        risk_summary: "Alternate unencrypted HTTP service listening",
        severity: PortRiskSeverity::Low,
        score_deduction: 3,
        max_category_deduction: 6,
    },
];

pub fn lookup_defensive_audit_port(port: u16) -> Option<&'static PortAuditSpec> {
    DEFENSIVE_AUDIT_PORTS.iter().find(|spec| spec.port == port)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenPortFinding {
    pub port: u16,
    pub service_name: String,
    pub severity: PortRiskSeverity,
    pub risk_summary: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ArpConsistencyStatus {
    HealthyVerified,
    PendingConfirmation,
    AnomalyConfirmed,
    StandbySandbox,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ArpAnomalyKind {
    GatewayMacChanged,
    DuplicateMacClaimed,
    RapidIpMacFlip,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArpAnomalyFinding {
    pub kind: ArpAnomalyKind,
    pub severity: PortRiskSeverity,
    pub signature_key: String,
    pub summary: String,
}

#[derive(Debug, Clone, Default)]
pub struct ArpConsistencyTracker {
    consecutive_counts: HashMap<String, u8>,
    emitted_signatures: HashSet<String>,
    previous_ip_to_mac: HashMap<Ipv4Addr, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpEvaluationOutcome {
    pub status: ArpConsistencyStatus,
    pub newly_confirmed_alerts: Vec<ArpAnomalyFinding>,
    pub active_anomalies: Vec<ArpAnomalyFinding>,
}

impl ArpConsistencyTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&mut self) {
        self.consecutive_counts.clear();
        self.emitted_signatures.clear();
        self.previous_ip_to_mac.clear();
    }

    pub fn evaluate_neighbor_snapshot(
        &mut self,
        enrolled_gateway_ip: Ipv4Addr,
        enrolled_gateway_mac: &str,
        neighbors: &[(Ipv4Addr, String)],
    ) -> ArpEvaluationOutcome {
        let normalized_enrolled_gw_mac = enrolled_gateway_mac.trim().to_ascii_uppercase();
        let mut candidates: Vec<ArpAnomalyFinding> = Vec::new();
        let mut ips_by_mac: HashMap<String, Vec<Ipv4Addr>> = HashMap::new();
        let mut current_ip_to_mac: HashMap<Ipv4Addr, String> = HashMap::new();

        for (ip, raw_mac) in neighbors {
            if classify_ipv4_scope(*ip) != SubnetScopeClass::Rfc1918Private {
                continue;
            }
            let mac = raw_mac.trim().to_ascii_uppercase();
            if !is_unicast_mac_str(&mac) {
                continue;
            }

            current_ip_to_mac.insert(*ip, mac.clone());
            ips_by_mac.entry(mac.clone()).or_default().push(*ip);

            if *ip == enrolled_gateway_ip && mac != normalized_enrolled_gw_mac {
                let sig = format!("GW_MAC::{enrolled_gateway_ip}::{mac}");
                candidates.push(ArpAnomalyFinding {
                    kind: ArpAnomalyKind::GatewayMacChanged,
                    severity: PortRiskSeverity::Critical,
                    signature_key: sig,
                    summary: format!(
                        "Gateway {} reported MAC {} instead of enrolled {}. Verify router replacement, Mesh Wi-Fi BSSID/VRRP failover, or potential ARP spoofing.",
                        enrolled_gateway_ip, mac, normalized_enrolled_gw_mac
                    ),
                });
            }
        }

        for (mac, mut ips) in ips_by_mac {
            ips.sort_unstable();
            ips.dedup();
            if ips.len() >= 2 {
                let ip_list: Vec<String> = ips.iter().map(ToString::to_string).collect();
                let joined = ip_list.join(", ");
                let sig = format!("DUP_MAC::{mac}::{joined}");
                candidates.push(ArpAnomalyFinding {
                    kind: ArpAnomalyKind::DuplicateMacClaimed,
                    severity: PortRiskSeverity::High,
                    signature_key: sig,
                    summary: format!(
                        "Hardware MAC {} is simultaneously claimed by multiple local IPs ({}). Common causes: VM bridge/container NAT, Wi-Fi repeater proxy-ARP, or ARP spoofing.",
                        mac, joined
                    ),
                });
            }
        }

        for (ip, new_mac) in &current_ip_to_mac {
            if *ip == enrolled_gateway_ip {
                continue;
            }
            if let Some(prev_mac) = self.previous_ip_to_mac.get(ip) {
                if prev_mac != new_mac {
                    let sig = format!("IP_FLIP::{ip}::{new_mac}");
                    candidates.push(ArpAnomalyFinding {
                        kind: ArpAnomalyKind::RapidIpMacFlip,
                        severity: PortRiskSeverity::Medium,
                        signature_key: sig,
                        summary: format!(
                            "IPv4 {} switched hardware MAC from {} to {}. May indicate DHCP lease reassignment or local IP conflict.",
                            ip, prev_mac, new_mac
                        ),
                    });
                }
            }
        }

        let candidate_keys: HashSet<String> = candidates
            .iter()
            .map(|item| item.signature_key.clone())
            .collect();

        self.consecutive_counts
            .retain(|existing_key, _| candidate_keys.contains(existing_key));
        self.emitted_signatures
            .retain(|existing_key| candidate_keys.contains(existing_key));

        let mut newly_confirmed = Vec::new();
        let mut active_confirmed = Vec::new();
        let mut any_pending = false;

        for finding in candidates {
            let counter = self
                .consecutive_counts
                .entry(finding.signature_key.clone())
                .or_insert(0);
            *counter = counter.saturating_add(1);

            if *counter >= ARP_CONFIRMATION_THRESHOLD {
                if self.emitted_signatures.insert(finding.signature_key.clone()) {
                    newly_confirmed.push(finding.clone());
                }
                active_confirmed.push(finding);
            } else {
                any_pending = true;
            }
        }

        for (ip, new_mac) in current_ip_to_mac {
            let flip_sig = format!("IP_FLIP::{ip}::{new_mac}");
            if !self.consecutive_counts.contains_key(&flip_sig)
                || self.emitted_signatures.contains(&flip_sig)
            {
                self.previous_ip_to_mac.insert(ip, new_mac);
            }
        }

        let status = if !active_confirmed.is_empty() {
            ArpConsistencyStatus::AnomalyConfirmed
        } else if any_pending {
            ArpConsistencyStatus::PendingConfirmation
        } else {
            ArpConsistencyStatus::HealthyVerified
        };

        ArpEvaluationOutcome {
            status,
            newly_confirmed_alerts: newly_confirmed,
            active_anomalies: active_confirmed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedUpnpControlEndpoint {
    pub host_ip: Ipv4Addr,
    pub port: u16,
    pub control_path: String,
    pub service_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpnpPortMappingRecord {
    pub external_port: u16,
    pub protocol: String,
    pub internal_client: String,
    pub internal_port: u16,
    pub enabled: bool,
    pub description: String,
    pub lease_duration_seconds: u32,
}

pub const ALLOWED_UPNP_IGD_SERVICE_TYPES: &[&str] = &[
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANIPConnection:2",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
];

pub fn is_allowed_upnp_igd_service_type(service_type: &str) -> bool {
    ALLOWED_UPNP_IGD_SERVICE_TYPES.contains(&service_type.trim())
}

pub fn extract_upnp_igd_control_endpoints(
    device_xml_bytes: &[u8],
    gateway_ip: Ipv4Addr,
    base_port: u16,
) -> Result<Vec<ValidatedUpnpControlEndpoint>, ParserError> {
    if classify_ipv4_scope(gateway_ip) != SubnetScopeClass::Rfc1918Private {
        return Err(ParserError::SsrfBlocked);
    }

    let text = validate_safe_xml_envelope(device_xml_bytes)?;
    let mut endpoints = Vec::new();
    let mut cursor = 0usize;

    while let Some(rel_start) = text[cursor..].find("<service>") {
        let block_start = cursor + rel_start + "<service>".len();
        let Some(rel_end) = text[block_start..].find("</service>") else {
            break;
        };
        let service_block = &text[block_start..block_start + rel_end];
        cursor = block_start + rel_end + "</service>".len();

        let Some(raw_service_type) = extract_xml_local_tag_value(service_block, "serviceType") else {
            continue;
        };
        let service_type = raw_service_type.trim().to_owned();
        if !is_allowed_upnp_igd_service_type(&service_type) {
            continue;
        }

        let Some(raw_control) = extract_xml_local_tag_value(service_block, "controlURL") else {
            continue;
        };
        let trimmed = raw_control.trim();
        if trimmed.is_empty() || trimmed.contains("..") || trimmed.contains('\\') {
            continue;
        }

        let resolved = if trimmed
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
        {
            let loc = validate_ssdp_location_url(trimmed, gateway_ip)?;
            ValidatedUpnpControlEndpoint {
                host_ip: loc.host_ip,
                port: loc.port,
                control_path: loc.path,
                service_type,
            }
        } else {
            let normalized_path = if trimmed.starts_with('/') {
                trimmed.to_owned()
            } else {
                format!("/{trimmed}")
            };
            let full = format!("http://{gateway_ip}:{base_port}{normalized_path}");
            let loc = validate_ssdp_location_url(&full, gateway_ip)?;
            ValidatedUpnpControlEndpoint {
                host_ip: loc.host_ip,
                port: loc.port,
                control_path: loc.path,
                service_type,
            }
        };

        if !endpoints.iter().any(|existing: &ValidatedUpnpControlEndpoint| {
            existing.port == resolved.port && existing.control_path == resolved.control_path
        }) && endpoints.len() < 4
        {
            endpoints.push(resolved);
        }
    }

    Ok(endpoints)
}

pub fn build_soap_get_port_mapping_request(
    endpoint: &ValidatedUpnpControlEndpoint,
    mapping_index: u16,
) -> Result<String, ParserError> {
    let clean_service_type = endpoint.service_type.trim();
    if !is_allowed_upnp_igd_service_type(clean_service_type) {
        return Err(ParserError::MalformedXml);
    }
    if !endpoint.control_path.starts_with('/')
        || endpoint.control_path.contains("..")
        || endpoint
            .control_path
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(ParserError::SsrfBlocked);
    }

    let body = format!(
        "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:GetGenericPortMappingEntry xmlns:u=\"{}\"><NewPortMappingIndex>{}</NewPortMappingIndex></u:GetGenericPortMappingEntry></s:Body></s:Envelope>",
        clean_service_type, mapping_index
    );
    Ok(format!(
        "POST {} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"{}#GetGenericPortMappingEntry\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        endpoint.control_path,
        endpoint.host_ip,
        endpoint.port,
        clean_service_type,
        body.len(),
        body
    ))
}

pub fn parse_soap_port_mapping_response(
    xml_bytes: &[u8],
) -> Result<Option<UpnpPortMappingRecord>, ParserError> {
    let text = validate_safe_xml_envelope(xml_bytes)?;

    if text.contains("SpecifiedArrayIndexInvalid")
        || text.contains("<errorCode>713</errorCode>")
        || text.contains(":Fault>")
        || text.contains("<Fault>")
    {
        return Ok(None);
    }

    let Some(ext_port_str) = extract_xml_local_tag_value(&text, "NewExternalPort") else {
        return Ok(None);
    };
    let external_port = ext_port_str
        .trim()
        .parse::<u16>()
        .map_err(|_| ParserError::MalformedXml)?;
    if external_port == 0 {
        return Ok(None);
    }

    let protocol_raw = extract_xml_local_tag_value(&text, "NewProtocol")
        .unwrap_or_else(|| "TCP".to_owned())
        .to_ascii_uppercase();
    let protocol = if protocol_raw == "UDP" {
        "UDP".to_owned()
    } else {
        "TCP".to_owned()
    };

    let internal_port = extract_xml_local_tag_value(&text, "NewInternalPort")
        .and_then(|s| s.trim().parse::<u16>().ok())
        .unwrap_or(external_port);

    let raw_client = extract_xml_local_tag_value(&text, "NewInternalClient")
        .unwrap_or_else(|| "0.0.0.0".to_owned());
    let internal_client = raw_client
        .trim()
        .parse::<Ipv4Addr>()
        .map(|ip| ip.to_string())
        .unwrap_or_else(|_| "Unknown".to_owned());

    let enabled = extract_xml_local_tag_value(&text, "NewEnabled")
        .map(|v| v.trim() == "1" || v.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(true);

    let description = extract_xml_local_tag_value(&text, "NewPortMappingDescription")
        .and_then(|d| sanitize_lan_text(&d))
        .unwrap_or_else(|| "Unnamed UPnP Mapping".to_owned());

    let lease_duration_seconds = extract_xml_local_tag_value(&text, "NewLeaseDuration")
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);

    Ok(Some(UpnpPortMappingRecord {
        external_port,
        protocol,
        internal_client,
        internal_port,
        enabled,
        description,
        lease_duration_seconds,
    }))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScoreDeductionItem {
    pub code: String,
    pub label: String,
    pub points_deducted: u8,
    pub affected_target: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostOpenPortsInput {
    pub display_name: String,
    pub ipv4_address: String,
    pub is_gateway: bool,
    pub open_ports: Vec<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExposureScoreEvaluation {
    pub score: u8,
    pub deductions: Vec<ScoreDeductionItem>,
}

pub fn compute_exposure_score(
    arp_anomalies: &[ArpAnomalyFinding],
    upnp_mappings: &[UpnpPortMappingRecord],
    host_ports: &[HostOpenPortsInput],
) -> ExposureScoreEvaluation {
    let mut deductions: Vec<ScoreDeductionItem> = Vec::new();
    let mut saw_gw_mismatch = false;
    let mut saw_dup_mac = false;

    for anomaly in arp_anomalies {
        match anomaly.kind {
            ArpAnomalyKind::GatewayMacChanged if !saw_gw_mismatch => {
                saw_gw_mismatch = true;
                deductions.push(ScoreDeductionItem {
                    code: "GATEWAY_MAC_ANOMALY".to_owned(),
                    label: "Gateway hardware MAC differs from enrolled fingerprint".to_owned(),
                    points_deducted: 30,
                    affected_target: "Default Gateway".to_owned(),
                });
            }
            ArpAnomalyKind::DuplicateMacClaimed if !saw_dup_mac => {
                saw_dup_mac = true;
                deductions.push(ScoreDeductionItem {
                    code: "DUPLICATE_ARP_MAC".to_owned(),
                    label: "Duplicate hardware MAC claimed across multiple local IPs".to_owned(),
                    points_deducted: 20,
                    affected_target: "LAN Neighbor Table".to_owned(),
                });
            }
            _ => {}
        }
    }

    let enabled_mappings: Vec<&UpnpPortMappingRecord> =
        upnp_mappings.iter().filter(|m| m.enabled).collect();
    let mut upnp_total_deducted = 0u8;
    for mapping in enabled_mappings {
        if upnp_total_deducted >= 25 {
            break;
        }
        upnp_total_deducted = upnp_total_deducted.saturating_add(5);
        deductions.push(ScoreDeductionItem {
            code: "UPNP_EXTERNAL_FORWARD".to_owned(),
            label: format!(
                "Active UPnP WAN port forward {} {} -> {}:{}",
                mapping.protocol,
                mapping.external_port,
                mapping.internal_client,
                mapping.internal_port
            ),
            points_deducted: 5,
            affected_target: mapping.internal_client.clone(),
        });
    }

    let mut per_port_accumulated: HashMap<u16, u8> = HashMap::new();

    for host in host_ports {
        let mut sorted_ports = host.open_ports.clone();
        sorted_ports.sort_unstable();
        sorted_ports.dedup();

        for port in sorted_ports {
            let Some(spec) = lookup_defensive_audit_port(port) else {
                continue;
            };
            if (port == 80 || port == 8080 || port == 1900) && !host.is_gateway {
                continue;
            }

            let used = per_port_accumulated.entry(port).or_insert(0);
            if *used >= spec.max_category_deduction {
                continue;
            }
            let remaining = spec.max_category_deduction - *used;
            let applied = spec.score_deduction.min(remaining);
            *used = used.saturating_add(applied);

            deductions.push(ScoreDeductionItem {
                code: format!("OPEN_PORT_{}", spec.port),
                label: format!("{} (TCP/{}) — {}", spec.service_name, spec.port, spec.risk_summary),
                points_deducted: applied,
                affected_target: format!("{} ({})", host.display_name, host.ipv4_address),
            });
        }
    }

    let total_deducted: u32 = deductions
        .iter()
        .map(|item| u32::from(item.points_deducted))
        .sum();
    let clamped_score = 100u32.saturating_sub(total_deducted).min(100) as u8;

    ExposureScoreEvaluation {
        score: clamped_score,
        deductions,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RouterHygieneAdvisory {
    pub id: String,
    pub priority: PortRiskSeverity,
    pub title: String,
    pub recommendation: String,
    pub detected_locally: bool,
}

pub fn generate_router_hygiene_advisories(
    gateway_open_ports: &[u16],
    upnp_mappings: &[UpnpPortMappingRecord],
    gateway_model: Option<&str>,
) -> Vec<RouterHygieneAdvisory> {
    let mut advisories = Vec::new();
    let clean_router_label = gateway_model
        .map(str::trim)
        .filter(|m| !m.is_empty() && !is_generic_placeholder_name(m));
    let model_suffix = clean_router_label
        .map(|m| format!(" on {m}"))
        .unwrap_or_else(|| " on your router".to_owned());

    if gateway_open_ports.contains(&23) {
        advisories.push(RouterHygieneAdvisory {
            id: "disable_gateway_telnet".to_owned(),
            priority: PortRiskSeverity::Critical,
            title: "Disable Router Telnet Service (TCP/23)".to_owned(),
            recommendation: format!(
                "Cleartext Telnet is open{model_suffix}. Log into your router admin console and disable Telnet on both LAN and WAN interfaces."
            ),
            detected_locally: true,
        });
    }

    let active_upnp_count = upnp_mappings.iter().filter(|m| m.enabled).count();
    if active_upnp_count > 0 {
        advisories.push(RouterHygieneAdvisory {
            id: "review_upnp_mappings".to_owned(),
            priority: PortRiskSeverity::High,
            title: format!("Review {active_upnp_count} Active UPnP External Port Forwards"),
            recommendation: "UPnP IGD allows any local app or IoT device to open inbound WAN ports automatically. Disable UPnP on your router if not needed for gaming/P2P, and use manual port rules only when required.".to_owned(),
            detected_locally: true,
        });
    } else {
        advisories.push(RouterHygieneAdvisory {
            id: "keep_upnp_disabled_if_unused".to_owned(),
            priority: PortRiskSeverity::Low,
            title: "Keep Router UPnP Disabled Unless Explicitly Needed".to_owned(),
            recommendation: "Zero active UPnP port mappings were reported. Keep UPnP disabled in router NAT settings so compromised IoT devices cannot open inbound internet ports.".to_owned(),
            detected_locally: false,
        });
    }

    if gateway_open_ports.contains(&80) || gateway_open_ports.contains(&8080) {
        advisories.push(RouterHygieneAdvisory {
            id: "prefer_https_admin".to_owned(),
            priority: PortRiskSeverity::Medium,
            title: "Enable HTTPS-Only Router Web Administration".to_owned(),
            recommendation: format!(
                "Unencrypted HTTP administration is reachable{model_suffix}. Enable HTTPS management in router settings so admin session cookies are encrypted over Wi-Fi."
            ),
            detected_locally: true,
        });
    }

    advisories.push(RouterHygieneAdvisory {
        id: "replace_default_credentials".to_owned(),
        priority: PortRiskSeverity::High,
        title: "Verify Unique Router Admin Password & Current Firmware".to_owned(),
        recommendation: format!(
            "AEGIS never tests router passwords. Confirm your admin password{model_suffix} has been changed from the factory sticker default and install official ISP/vendor security firmware updates."
        ),
        detected_locally: false,
    });

    advisories.push(RouterHygieneAdvisory {
        id: "wifi_wpa3_and_iot_isolation".to_owned(),
        priority: PortRiskSeverity::Medium,
        title: "Use WPA3-SAE / WPA2-AES, Disable WPS, and Isolate IoT Devices".to_owned(),
        recommendation: "Disable Wi-Fi Protected Setup (WPS PIN), prefer WPA3-SAE (or WPA2-AES), and place smart TVs, cameras, and IoT plugs on an isolated Guest SSID.".to_owned(),
        detected_locally: false,
    });

    advisories.push(RouterHygieneAdvisory {
        id: "disable_wan_remote_admin".to_owned(),
        priority: PortRiskSeverity::Medium,
        title: "Ensure WAN Remote Management Remains Disabled".to_owned(),
        recommendation: "Verify in router firewall settings that WAN HTTP/HTTPS/SSH/TR-069 remote administration from the public internet is turned off unless required by your ISP.".to_owned(),
        detected_locally: false,
    });

    advisories
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arp_confirmation_window_ignores_single_transient_glitch_and_alerts_on_sustained_mismatch() {
        let mut tracker = ArpConsistencyTracker::new();
        let gw_ip = Ipv4Addr::new(192, 168, 1, 1);
        let enrolled_mac = "30:1F:48:AA:BB:CC";

        let healthy = vec![
            (gw_ip, "30:1F:48:AA:BB:CC".to_owned()),
            (Ipv4Addr::new(192, 168, 1, 20), "F4:B3:01:11:22:33".to_owned()),
        ];
        let step0 = tracker.evaluate_neighbor_snapshot(gw_ip, enrolled_mac, &healthy);
        assert_eq!(step0.status, ArpConsistencyStatus::HealthyVerified);
        assert!(step0.newly_confirmed_alerts.is_empty());

        let transient_mismatch = vec![
            (gw_ip, "DE:AD:BE:EF:00:01".to_owned()),
            (Ipv4Addr::new(192, 168, 1, 20), "F4:B3:01:11:22:33".to_owned()),
        ];
        let step1 = tracker.evaluate_neighbor_snapshot(gw_ip, enrolled_mac, &transient_mismatch);
        assert_eq!(step1.status, ArpConsistencyStatus::PendingConfirmation);
        assert!(step1.newly_confirmed_alerts.is_empty());

        let recovered = tracker.evaluate_neighbor_snapshot(gw_ip, enrolled_mac, &healthy);
        assert_eq!(recovered.status, ArpConsistencyStatus::HealthyVerified);
        assert!(recovered.newly_confirmed_alerts.is_empty());

        let sustained_1 =
            tracker.evaluate_neighbor_snapshot(gw_ip, enrolled_mac, &transient_mismatch);
        assert!(sustained_1.newly_confirmed_alerts.is_empty());

        let sustained_2 =
            tracker.evaluate_neighbor_snapshot(gw_ip, enrolled_mac, &transient_mismatch);
        assert_eq!(sustained_2.status, ArpConsistencyStatus::AnomalyConfirmed);
        assert_eq!(sustained_2.newly_confirmed_alerts.len(), 1);
        assert_eq!(
            sustained_2.newly_confirmed_alerts[0].kind,
            ArpAnomalyKind::GatewayMacChanged
        );

        let sustained_3 =
            tracker.evaluate_neighbor_snapshot(gw_ip, enrolled_mac, &transient_mismatch);
        assert_eq!(sustained_3.status, ArpConsistencyStatus::AnomalyConfirmed);
        assert!(sustained_3.newly_confirmed_alerts.is_empty());
    }

    #[test]
    fn deterministic_exposure_score_rubric_deducts_and_clamps_cleanly() {
        let clean = compute_exposure_score(&[], &[], &[]);
        assert_eq!(clean.score, 100);
        assert!(clean.deductions.is_empty());

        let hosts = vec![
            HostOpenPortsInput {
                display_name: "Home Router".to_owned(),
                ipv4_address: "192.168.1.1".to_owned(),
                is_gateway: true,
                open_ports: vec![23, 80],
            },
            HostOpenPortsInput {
                display_name: "Office PC".to_owned(),
                ipv4_address: "192.168.1.15".to_owned(),
                is_gateway: false,
                open_ports: vec![445, 3389],
            },
        ];
        let mappings = vec![UpnpPortMappingRecord {
            external_port: 51820,
            protocol: "UDP".to_owned(),
            internal_client: "192.168.1.15".to_owned(),
            internal_port: 51820,
            enabled: true,
            description: "Game Session".to_owned(),
            lease_duration_seconds: 3600,
        }];

        let first_eval = compute_exposure_score(&[], &mappings, &hosts);
        let second_eval = compute_exposure_score(&[], &mappings, &hosts);
        assert_eq!(first_eval, second_eval);
        assert_eq!(first_eval.score, 100 - (20 + 3 + 10 + 15 + 5));

        let extreme_anomalies = vec![
            ArpAnomalyFinding {
                kind: ArpAnomalyKind::GatewayMacChanged,
                severity: PortRiskSeverity::Critical,
                signature_key: "GW".to_owned(),
                summary: "Mismatch".to_owned(),
            },
            ArpAnomalyFinding {
                kind: ArpAnomalyKind::DuplicateMacClaimed,
                severity: PortRiskSeverity::High,
                signature_key: "DUP".to_owned(),
                summary: "Dup".to_owned(),
            },
        ];
        let many_hosts = vec![
            HostOpenPortsInput {
                display_name: "Host A".to_owned(),
                ipv4_address: "192.168.1.2".to_owned(),
                is_gateway: true,
                open_ports: vec![21, 23, 445, 3389, 5900],
            },
            HostOpenPortsInput {
                display_name: "Host B".to_owned(),
                ipv4_address: "192.168.1.3".to_owned(),
                is_gateway: false,
                open_ports: vec![21, 23, 445, 3389, 5900],
            },
        ];
        let clamped = compute_exposure_score(&extreme_anomalies, &mappings, &many_hosts);
        assert_eq!(clamped.score, 0);
    }

    #[test]
    fn upnp_soap_parser_extracts_port_mappings_and_blocks_xxe_and_ssrf() {
        let gw_ip = Ipv4Addr::new(192, 168, 1, 1);
        let igd_xml = br#"<?xml version="1.0"?>
        <root>
            <device>
                <serviceList>
                    <service>
                        <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
                        <controlURL>/ctl/IPConn</controlURL>
                    </service>
                </serviceList>
            </device>
        </root>"#;

        let endpoints = extract_upnp_igd_control_endpoints(igd_xml, gw_ip, 5000).unwrap_or_default();
        assert_eq!(endpoints.len(), 1);
        assert_eq!(endpoints[0].control_path, "/ctl/IPConn");
        assert_eq!(endpoints[0].port, 5000);

        let ssrf_igd_xml = br#"<?xml version="1.0"?>
        <root><service>
            <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
            <controlURL>http://127.0.0.1:9000/ctl</controlURL>
        </service></root>"#;
        assert_eq!(
            extract_upnp_igd_control_endpoints(ssrf_igd_xml, gw_ip, 5000),
            Err(ParserError::SsrfBlocked)
        );

        let soap_ok = br#"<?xml version="1.0"?>
        <s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
            <s:Body>
                <u:GetGenericPortMappingEntryResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">
                    <NewRemoteHost></NewRemoteHost>
                    <NewExternalPort>3074</NewExternalPort>
                    <NewProtocol>UDP</NewProtocol>
                    <NewInternalPort>3074</NewInternalPort>
                    <NewInternalClient>192.168.1.42</NewInternalClient>
                    <NewEnabled>1</NewEnabled>
                    <NewPortMappingDescription>Xbox Live</NewPortMappingDescription>
                    <NewLeaseDuration>7200</NewLeaseDuration>
                </u:GetGenericPortMappingEntryResponse>
            </s:Body>
        </s:Envelope>"#;

        let parsed = parse_soap_port_mapping_response(soap_ok);
        assert!(parsed.is_ok());
        let record = parsed.ok().flatten();
        assert!(record.is_some());
        if let Some(m) = record {
            assert_eq!(m.external_port, 3074);
            assert_eq!(m.protocol, "UDP");
            assert_eq!(m.internal_client, "192.168.1.42");
            assert_eq!(m.internal_port, 3074);
            assert!(m.enabled);
            assert_eq!(m.description, "Xbox Live");
            assert_eq!(m.lease_duration_seconds, 7200);
        }

        let soap_end = br#"<?xml version="1.0"?><s:Envelope><s:Body><s:Fault><detail><UPnPError><errorCode>713</errorCode><errorDescription>SpecifiedArrayIndexInvalid</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>"#;
        assert_eq!(parse_soap_port_mapping_response(soap_end), Ok(None));

        let soap_xxe = br#"<?xml version="1.0"?><!DOCTYPE bomb [<!ENTITY a "12345">]><s:Envelope><NewExternalPort>8080</NewExternalPort></s:Envelope>"#;
        assert_eq!(
            parse_soap_port_mapping_response(soap_xxe),
            Err(ParserError::XmlExternalEntityBlocked)
        );

        let injected_service_xml = br#"<?xml version="1.0"?>
        <root><service>
            <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1" X-Injected: pwned</serviceType>
            <controlURL>/ctl/IPConn</controlURL>
        </service></root>"#;
        let injected_endpoints =
            extract_upnp_igd_control_endpoints(injected_service_xml, gw_ip, 5000).unwrap_or_default();
        assert!(injected_endpoints.is_empty());

        let tampered_endpoint = ValidatedUpnpControlEndpoint {
            host_ip: gw_ip,
            port: 5000,
            control_path: "/ctl/IPConn".to_owned(),
            service_type: "urn:schemas-upnp-org:service:WANIPConnection:1\"\r\nX-Evil: 1".to_owned(),
        };
        assert_eq!(
            build_soap_get_port_mapping_request(&tampered_endpoint, 0),
            Err(ParserError::MalformedXml)
        );
        assert!(build_soap_get_port_mapping_request(&endpoints[0], 0).is_ok());
    }
}
