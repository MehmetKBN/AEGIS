use crate::contracts::{
    AdapterKind, LiveNetworkSnapshot, SessionLockState, TrustDenialReason, TrustPosture,
    TrustedNetworkRecord, WindowsNetworkCategory,
};
use crate::error::{IpcError, IpcResult};
use crate::network::{classify_ipv4_scope, compute_ipv4_subnet_cidr, SubnetScopeClass};
use std::net::Ipv4Addr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionClass {
    PassiveLocalMetadataRead,
    UnlockedProtectedRead,
    TrustedHomeDiscovery,
    HighImpactMutation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationDecision {
    Allowed,
    DeniedSandbox,
    DeniedLocked,
    DeniedReauthRequired,
}

pub fn compute_pin_lockout_seconds(consecutive_failures: u32) -> u64 {
    if consecutive_failures >= 7 {
        120
    } else if consecutive_failures >= 5 {
        30
    } else if consecutive_failures >= 3 {
        5
    } else {
        0
    }
}

pub fn evaluate_action_authorization(
    trust_posture: TrustPosture,
    session_lock_state: SessionLockState,
    action_class: ActionClass,
) -> IpcResult<AuthorizationDecision> {
    if action_class == ActionClass::PassiveLocalMetadataRead {
        return Ok(AuthorizationDecision::Allowed);
    }

    if session_lock_state == SessionLockState::Locked {
        return Err(IpcError::session_locked());
    }

    match action_class {
        ActionClass::PassiveLocalMetadataRead | ActionClass::UnlockedProtectedRead => {
            Ok(AuthorizationDecision::Allowed)
        }
        ActionClass::TrustedHomeDiscovery => match trust_posture {
            TrustPosture::TrustedHome => Ok(AuthorizationDecision::Allowed),
            TrustPosture::PassiveSandbox => Err(IpcError::sandbox_restricted()),
        },
        ActionClass::HighImpactMutation => Err(IpcError::unauthorized_action()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawAdapterObservation {
    pub interface_name: String,
    pub interface_description: String,
    pub interface_guid: String,
    pub network_profile_name: String,
    pub adapter_kind: AdapterKind,
    pub is_vpn_or_tunnel: bool,
    pub ipv4_address: Option<Ipv4Addr>,
    pub prefix_length: Option<u8>,
    pub gateway_ipv4: Option<Ipv4Addr>,
    pub gateway_mac: Option<String>,
    pub wifi_bssid: Option<String>,
    pub network_category: WindowsNetworkCategory,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkTrustEvaluation {
    pub posture: TrustPosture,
    pub snapshot: LiveNetworkSnapshot,
}

pub fn evaluate_network_trust(
    observation: Option<&RawAdapterObservation>,
    enrolled_networks: &[TrustedNetworkRecord],
) -> NetworkTrustEvaluation {
    let Some(obs) = observation else {
        return NetworkTrustEvaluation {
            posture: TrustPosture::PassiveSandbox,
            snapshot: LiveNetworkSnapshot {
                interface_name: "Disconnected".to_owned(),
                interface_description: "No active IPv4 network interface detected".to_owned(),
                interface_guid: String::new(),
                network_profile_name: "Offline".to_owned(),
                adapter_kind: AdapterKind::Other,
                is_vpn_or_tunnel: false,
                ipv4_address: None,
                subnet_prefix: None,
                is_rfc1918: false,
                gateway_ipv4: None,
                gateway_mac: None,
                wifi_bssid: None,
                network_category: WindowsNetworkCategory::Unknown,
                eligible_for_trust_enrollment: false,
                status_reason: TrustDenialReason::NoActiveAdapter,
                matched_trusted_network_id: None,
                matched_trusted_network_name: None,
            },
        };
    };

    let is_rfc1918 = obs
        .ipv4_address
        .map(|ip| classify_ipv4_scope(ip) == SubnetScopeClass::Rfc1918Private)
        .unwrap_or(false);

    let subnet_prefix = match (obs.ipv4_address, obs.prefix_length) {
        (Some(ip), Some(prefix)) => compute_ipv4_subnet_cidr(ip, prefix),
        _ => None,
    };

    let normalized_gateway_mac = obs.gateway_mac.as_ref().map(|m| m.to_ascii_uppercase());
    let normalized_bssid = obs.wifi_bssid.as_ref().map(|b| b.to_ascii_uppercase());
    let normalized_guid = obs.interface_guid.trim().to_ascii_uppercase();

    let eligibility_failure = if obs.is_vpn_or_tunnel || obs.adapter_kind == AdapterKind::VpnTunnel {
        Some(TrustDenialReason::VpnOrTunnelInterface)
    } else if obs.network_category == WindowsNetworkCategory::Public {
        Some(TrustDenialReason::PublicNetworkCategory)
    } else if obs.network_category == WindowsNetworkCategory::Unknown {
        Some(TrustDenialReason::UnknownNetworkCategory)
    } else if !is_rfc1918 || subnet_prefix.is_none() {
        Some(TrustDenialReason::NonRfc1918Subnet)
    } else if obs.gateway_ipv4.is_none() || normalized_gateway_mac.is_none() {
        Some(TrustDenialReason::MissingGatewayMac)
    } else {
        None
    };

    if let Some(reason) = eligibility_failure {
        return NetworkTrustEvaluation {
            posture: TrustPosture::PassiveSandbox,
            snapshot: LiveNetworkSnapshot {
                interface_name: obs.interface_name.clone(),
                interface_description: obs.interface_description.clone(),
                interface_guid: normalized_guid,
                network_profile_name: obs.network_profile_name.clone(),
                adapter_kind: obs.adapter_kind,
                is_vpn_or_tunnel: obs.is_vpn_or_tunnel,
                ipv4_address: obs.ipv4_address.map(|ip| ip.to_string()),
                subnet_prefix,
                is_rfc1918,
                gateway_ipv4: obs.gateway_ipv4.map(|ip| ip.to_string()),
                gateway_mac: normalized_gateway_mac,
                wifi_bssid: normalized_bssid,
                network_category: obs.network_category,
                eligible_for_trust_enrollment: false,
                status_reason: reason,
                matched_trusted_network_id: None,
                matched_trusted_network_name: None,
            },
        };
    }

    let live_subnet = subnet_prefix.clone().unwrap_or_default();
    let live_gw_mac = normalized_gateway_mac.clone().unwrap_or_default();

    let same_interface_and_subnet: Vec<&TrustedNetworkRecord> = enrolled_networks
        .iter()
        .filter(|rec| {
            rec.interface_guid.eq_ignore_ascii_case(&normalized_guid)
                && rec.subnet_prefix == live_subnet
        })
        .collect();

    if same_interface_and_subnet.is_empty() {
        return NetworkTrustEvaluation {
            posture: TrustPosture::PassiveSandbox,
            snapshot: LiveNetworkSnapshot {
                interface_name: obs.interface_name.clone(),
                interface_description: obs.interface_description.clone(),
                interface_guid: normalized_guid,
                network_profile_name: obs.network_profile_name.clone(),
                adapter_kind: obs.adapter_kind,
                is_vpn_or_tunnel: obs.is_vpn_or_tunnel,
                ipv4_address: obs.ipv4_address.map(|ip| ip.to_string()),
                subnet_prefix: Some(live_subnet),
                is_rfc1918: true,
                gateway_ipv4: obs.gateway_ipv4.map(|ip| ip.to_string()),
                gateway_mac: Some(live_gw_mac),
                wifi_bssid: normalized_bssid,
                network_category: obs.network_category,
                eligible_for_trust_enrollment: true,
                status_reason: TrustDenialReason::NotEnrolled,
                matched_trusted_network_id: None,
                matched_trusted_network_name: None,
            },
        };
    }

    let mut saw_mac_mismatch = false;
    let mut saw_bssid_mismatch = false;

    for candidate in same_interface_and_subnet {
        if !candidate.gateway_mac.eq_ignore_ascii_case(&live_gw_mac) {
            saw_mac_mismatch = true;
            continue;
        }

        if let Some(ref saved_bssid) = candidate.wifi_bssid {
            match normalized_bssid.as_deref() {
                Some(live_b) if saved_bssid.eq_ignore_ascii_case(live_b) => {}
                _ => {
                    saw_bssid_mismatch = true;
                    continue;
                }
            }
        }

        return NetworkTrustEvaluation {
            posture: TrustPosture::TrustedHome,
            snapshot: LiveNetworkSnapshot {
                interface_name: obs.interface_name.clone(),
                interface_description: obs.interface_description.clone(),
                interface_guid: normalized_guid,
                network_profile_name: obs.network_profile_name.clone(),
                adapter_kind: obs.adapter_kind,
                is_vpn_or_tunnel: obs.is_vpn_or_tunnel,
                ipv4_address: obs.ipv4_address.map(|ip| ip.to_string()),
                subnet_prefix: Some(live_subnet),
                is_rfc1918: true,
                gateway_ipv4: obs.gateway_ipv4.map(|ip| ip.to_string()),
                gateway_mac: Some(live_gw_mac),
                wifi_bssid: normalized_bssid,
                network_category: obs.network_category,
                eligible_for_trust_enrollment: true,
                status_reason: TrustDenialReason::EnrolledTrustedHome,
                matched_trusted_network_id: Some(candidate.id.clone()),
                matched_trusted_network_name: Some(candidate.nickname.clone()),
            },
        };
    }

    let denial = if saw_mac_mismatch {
        TrustDenialReason::GatewayMacMismatch
    } else if saw_bssid_mismatch {
        TrustDenialReason::BssidMismatch
    } else {
        TrustDenialReason::NotEnrolled
    };

    NetworkTrustEvaluation {
        posture: TrustPosture::PassiveSandbox,
        snapshot: LiveNetworkSnapshot {
            interface_name: obs.interface_name.clone(),
            interface_description: obs.interface_description.clone(),
            interface_guid: normalized_guid,
            network_profile_name: obs.network_profile_name.clone(),
            adapter_kind: obs.adapter_kind,
            is_vpn_or_tunnel: obs.is_vpn_or_tunnel,
            ipv4_address: obs.ipv4_address.map(|ip| ip.to_string()),
            subnet_prefix: Some(live_subnet),
            is_rfc1918: true,
            gateway_ipv4: obs.gateway_ipv4.map(|ip| ip.to_string()),
            gateway_mac: Some(live_gw_mac),
            wifi_bssid: normalized_bssid,
            network_category: obs.network_category,
            eligible_for_trust_enrollment: true,
            status_reason: denial,
            matched_trusted_network_id: None,
            matched_trusted_network_name: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::BootstrapStateRequest;
    use crate::error::IpcErrorCode;
    use crate::network::detect_vpn_or_tunnel_adapter;
    use crate::validation::{
        validate_canonical_local_executable_syntax, validate_network_nickname,
        validate_pin_format, validate_request_id,
    };

    fn sample_home_observation() -> RawAdapterObservation {
        RawAdapterObservation {
            interface_name: "Wi-Fi".to_owned(),
            interface_description: "Intel(R) Wi-Fi 6E AX211 160MHz".to_owned(),
            interface_guid: "{11111111-2222-3333-4444-555555555555}".to_owned(),
            network_profile_name: "HomeFiber-5G".to_owned(),
            adapter_kind: AdapterKind::WiFi,
            is_vpn_or_tunnel: false,
            ipv4_address: Some(Ipv4Addr::new(192, 168, 1, 42)),
            prefix_length: Some(24),
            gateway_ipv4: Some(Ipv4Addr::new(192, 168, 1, 1)),
            gateway_mac: Some("aa:bb:cc:dd:ee:01".to_owned()),
            wifi_bssid: Some("10:20:30:40:50:60".to_owned()),
            network_category: WindowsNetworkCategory::Private,
        }
    }

    fn sample_enrolled_record() -> TrustedNetworkRecord {
        TrustedNetworkRecord {
            id: "net_home_1".to_owned(),
            nickname: "Apartment Fiber".to_owned(),
            interface_guid: "{11111111-2222-3333-4444-555555555555}".to_owned(),
            subnet_prefix: "192.168.1.0/24".to_owned(),
            gateway_ipv4: "192.168.1.1".to_owned(),
            gateway_mac: "AA:BB:CC:DD:EE:01".to_owned(),
            wifi_bssid: Some("10:20:30:40:50:60".to_owned()),
            network_profile_name: "HomeFiber-5G".to_owned(),
            created_at_utc: "2026-11-29T00:00:00Z".to_owned(),
            last_matched_at_utc: None,
        }
    }

    #[test]
    fn default_trust_posture_is_passive_sandbox() {
        assert_eq!(TrustPosture::default(), TrustPosture::PassiveSandbox);
    }

    #[test]
    fn pin_lockout_enforces_exponential_backoff_tiers() {
        assert_eq!(compute_pin_lockout_seconds(0), 0);
        assert_eq!(compute_pin_lockout_seconds(2), 0);
        assert_eq!(compute_pin_lockout_seconds(3), 5);
        assert_eq!(compute_pin_lockout_seconds(4), 5);
        assert_eq!(compute_pin_lockout_seconds(5), 30);
        assert_eq!(compute_pin_lockout_seconds(6), 30);
        assert_eq!(compute_pin_lockout_seconds(7), 120);
        assert_eq!(compute_pin_lockout_seconds(12), 120);
    }

    #[test]
    fn enrolled_private_home_network_matches_trusted_home() {
        let obs = sample_home_observation();
        let enrolled = vec![sample_enrolled_record()];
        let eval = evaluate_network_trust(Some(&obs), &enrolled);
        assert_eq!(eval.posture, TrustPosture::TrustedHome);
        assert_eq!(eval.snapshot.status_reason, TrustDenialReason::EnrolledTrustedHome);
        assert_eq!(
            eval.snapshot.matched_trusted_network_name.as_deref(),
            Some("Apartment Fiber")
        );
    }

    #[test]
    fn public_network_category_forces_passive_sandbox_even_if_fingerprint_matches() {
        let mut obs = sample_home_observation();
        obs.network_category = WindowsNetworkCategory::Public;
        let enrolled = vec![sample_enrolled_record()];
        let eval = evaluate_network_trust(Some(&obs), &enrolled);
        assert_eq!(eval.posture, TrustPosture::PassiveSandbox);
        assert!(!eval.snapshot.eligible_for_trust_enrollment);
        assert_eq!(
            eval.snapshot.status_reason,
            TrustDenialReason::PublicNetworkCategory
        );
    }

    #[test]
    fn gateway_mac_mismatch_forces_passive_sandbox() {
        let mut obs = sample_home_observation();
        obs.gateway_mac = Some("AA:BB:CC:DD:EE:99".to_owned());
        let enrolled = vec![sample_enrolled_record()];
        let eval = evaluate_network_trust(Some(&obs), &enrolled);
        assert_eq!(eval.posture, TrustPosture::PassiveSandbox);
        assert_eq!(
            eval.snapshot.status_reason,
            TrustDenialReason::GatewayMacMismatch
        );
    }

    #[test]
    fn vpn_tunnel_adapter_is_excluded_and_forced_to_passive_sandbox() {
        assert!(detect_vpn_or_tunnel_adapter(
            131,
            "Ethernet 3",
            "Generic Adapter"
        ));
        assert!(detect_vpn_or_tunnel_adapter(
            6,
            "Tailscale",
            "Tailscale Tunnel"
        ));
        assert!(detect_vpn_or_tunnel_adapter(
            53,
            "wg0",
            "WireGuard Tunnel"
        ));

        let mut obs = sample_home_observation();
        obs.is_vpn_or_tunnel = true;
        obs.adapter_kind = AdapterKind::VpnTunnel;
        let enrolled = vec![sample_enrolled_record()];
        let eval = evaluate_network_trust(Some(&obs), &enrolled);
        assert_eq!(eval.posture, TrustPosture::PassiveSandbox);
        assert!(!eval.snapshot.eligible_for_trust_enrollment);
        assert_eq!(
            eval.snapshot.status_reason,
            TrustDenialReason::VpnOrTunnelInterface
        );
    }

    #[test]
    fn locked_session_denies_protected_operations() {
        let decision = evaluate_action_authorization(
            TrustPosture::TrustedHome,
            SessionLockState::Locked,
            ActionClass::UnlockedProtectedRead,
        );
        assert_eq!(
            decision,
            Err(IpcError::from_code(IpcErrorCode::SessionLocked))
        );
    }

    #[test]
    fn pin_and_nickname_validators_enforce_bounds() {
        assert!(validate_pin_format("482910").is_ok());
        assert!(validate_pin_format("12345").is_err());
        assert!(validate_pin_format("123 456").is_err());
        assert!(validate_network_nickname("Home Office LAN").is_ok());
        assert!(validate_network_nickname("<script>").is_err());
    }

    #[test]
    fn request_and_path_validators_reject_malformed_inputs() {
        assert!(validate_request_id("boot_req-001").is_ok());
        assert!(validate_request_id("<script>alert(1)</script>").is_err());
        assert!(validate_canonical_local_executable_syntax(r"C:\Program Files\App\client.exe").is_ok());
        assert!(validate_canonical_local_executable_syntax(r"\\server\share\client.exe").is_err());
        let parsed = serde_json::from_str::<BootstrapStateRequest>(r#"{"unexpectedField":true}"#);
        assert!(parsed.is_err());
    }
}
