use crate::security::net_env::read_active_host_network;
use crate::storage::EncryptedStorage;
use aegis_core::{
    evaluate_network_trust, validate_network_nickname, IpcError, LiveNetworkSnapshot,
    NetworkTrustEvaluation, TrustDenialReason, TrustPosture, TrustedNetworkRecord,
};
use chrono::Utc;
use uuid::Uuid;

#[derive(Debug, Default)]
pub struct TrustGuardRuntime {
    last_posture: Option<TrustPosture>,
    last_fingerprint_signature: Option<String>,
}

impl TrustGuardRuntime {
    fn compute_signature(snapshot: &LiveNetworkSnapshot) -> String {
        format!(
            "{}|{}|{}|{}|{:?}|{:?}",
            snapshot.interface_guid,
            snapshot.subnet_prefix.as_deref().unwrap_or(""),
            snapshot.gateway_ipv4.as_deref().unwrap_or(""),
            snapshot.gateway_mac.as_deref().unwrap_or(""),
            snapshot.network_category,
            snapshot.status_reason
        )
    }

    pub fn evaluate_against_storage(
        &mut self,
        storage: &EncryptedStorage,
    ) -> Result<NetworkTrustEvaluation, IpcError> {
        let observation = read_active_host_network();
        let enrolled = storage.list_trusted_networks()?;
        let evaluation = evaluate_network_trust(observation.as_ref(), &enrolled);

        if let Some(ref matched_id) = evaluation.snapshot.matched_trusted_network_id {
            let _ = storage.touch_trusted_network_match(matched_id);
        }

        let signature = Self::compute_signature(&evaluation.snapshot);
        let posture_changed = self.last_posture != Some(evaluation.posture);
        let signature_changed = self.last_fingerprint_signature.as_deref() != Some(&signature);

        if posture_changed || signature_changed {
            let summary = match evaluation.snapshot.status_reason {
                TrustDenialReason::EnrolledTrustedHome => format!(
                    "Matched trusted home network '{}' on {}.",
                    evaluation
                        .snapshot
                        .matched_trusted_network_name
                        .as_deref()
                        .unwrap_or("Home"),
                    evaluation.snapshot.interface_name
                ),
                TrustDenialReason::GatewayMacMismatch => format!(
                    "Gateway MAC changed on {}; forced Passive Sandbox.",
                    evaluation.snapshot.interface_name
                ),
                TrustDenialReason::BssidMismatch => format!(
                    "Wi-Fi BSSID changed on {}; forced Passive Sandbox.",
                    evaluation.snapshot.interface_name
                ),
                TrustDenialReason::PublicNetworkCategory => format!(
                    "Public network profile '{}' detected; Passive Sandbox enforced.",
                    evaluation.snapshot.network_profile_name
                ),
                TrustDenialReason::VpnOrTunnelInterface => format!(
                    "VPN or tunnel interface '{}' active; Passive Sandbox enforced.",
                    evaluation.snapshot.interface_name
                ),
                _ => format!(
                    "Passive Sandbox active on '{}' ({:?}).",
                    evaluation.snapshot.network_profile_name, evaluation.snapshot.status_reason
                ),
            };

            let _ = storage.append_audit_log("TRUST_GUARD", "POSTURE_EVALUATED", &summary);
            self.last_posture = Some(evaluation.posture);
            self.last_fingerprint_signature = Some(signature);
        }

        Ok(evaluation)
    }

    pub fn enroll_live_network(
        &mut self,
        storage: &EncryptedStorage,
        raw_nickname: &str,
    ) -> Result<NetworkTrustEvaluation, IpcError> {
        let nickname = validate_network_nickname(raw_nickname)?;
        let observation = read_active_host_network();
        let precheck = evaluate_network_trust(observation.as_ref(), &[]);

        if !precheck.snapshot.eligible_for_trust_enrollment {
            return Err(IpcError::network_ineligible_for_trust());
        }

        let Some(subnet_prefix) = precheck.snapshot.subnet_prefix.clone() else {
            return Err(IpcError::network_ineligible_for_trust());
        };
        let Some(gateway_ipv4) = precheck.snapshot.gateway_ipv4.clone() else {
            return Err(IpcError::network_ineligible_for_trust());
        };
        let Some(gateway_mac) = precheck.snapshot.gateway_mac.clone() else {
            return Err(IpcError::network_ineligible_for_trust());
        };

        let now_utc = Utc::now().to_rfc3339();
        let record = TrustedNetworkRecord {
            id: format!("net_{}", Uuid::new_v4().simple()),
            nickname: nickname.clone(),
            interface_guid: precheck.snapshot.interface_guid.clone(),
            subnet_prefix: subnet_prefix.clone(),
            gateway_ipv4,
            gateway_mac,
            wifi_bssid: precheck.snapshot.wifi_bssid.clone(),
            network_profile_name: precheck.snapshot.network_profile_name.clone(),
            created_at_utc: now_utc.clone(),
            last_matched_at_utc: Some(now_utc),
        };

        storage.upsert_trusted_network(&record)?;
        storage.append_audit_log(
            "TRUST_GUARD",
            "NETWORK_ENROLLED",
            &format!("Enrolled '{}' ({subnet_prefix}) as Trusted Home.", nickname),
        )?;

        self.last_posture = None;
        self.evaluate_against_storage(storage)
    }

    pub fn revoke_enrolled_network(
        &mut self,
        storage: &EncryptedStorage,
        network_id: &str,
    ) -> Result<NetworkTrustEvaluation, IpcError> {
        let removed = storage.delete_trusted_network(network_id)?;
        if !removed {
            return Err(IpcError::invalid_input());
        }

        storage.append_audit_log(
            "TRUST_GUARD",
            "NETWORK_REVOKED",
            "Revoked a Trusted Home network profile; re-evaluated posture.",
        )?;

        self.last_posture = None;
        self.evaluate_against_storage(storage)
    }

    pub fn clear_cached_posture(&mut self) {
        self.last_posture = None;
        self.last_fingerprint_signature = None;
    }
}
