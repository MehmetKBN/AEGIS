use crate::error::{IpcError, IpcResult};
use crate::network::sanitize_lan_text;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const MIN_RULE_COOLDOWN_SECONDS: u32 = 30;
pub const MAX_RULE_COOLDOWN_SECONDS: u32 = 86_400;
pub const DEFAULT_RULE_COOLDOWN_SECONDS: u32 = 300;
pub const MAX_GLOBAL_RULE_FIRINGS_PER_MINUTE: usize = 10;
pub const DEFAULT_PACKET_LOSS_THRESHOLD_PERCENT: u8 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RuleTriggerKind {
    UnknownMacJoined,
    GatewayMacChanged,
    UpnpPortOpened,
    IspPacketLossThreshold,
}

impl RuleTriggerKind {
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::UnknownMacJoined => "unknownMacJoined",
            Self::GatewayMacChanged => "gatewayMacChanged",
            Self::UpnpPortOpened => "upnpPortOpened",
            Self::IspPacketLossThreshold => "ispPacketLossThreshold",
        }
    }

    pub fn from_db_str(raw: &str) -> Option<Self> {
        match raw {
            "unknownMacJoined" => Some(Self::UnknownMacJoined),
            "gatewayMacChanged" => Some(Self::GatewayMacChanged),
            "upnpPortOpened" => Some(Self::UpnpPortOpened),
            "ispPacketLossThreshold" => Some(Self::IspPacketLossThreshold),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AllowedRuleAction {
    Notify,
    LogSnapshot,
    StartIspIncident,
    LockSensitiveActions,
}

impl AllowedRuleAction {
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Notify => "notify",
            Self::LogSnapshot => "logSnapshot",
            Self::StartIspIncident => "startIspIncident",
            Self::LockSensitiveActions => "lockSensitiveActions",
        }
    }

    pub fn from_db_str(raw: &str) -> Option<Self> {
        match raw {
            "notify" => Some(Self::Notify),
            "logSnapshot" => Some(Self::LogSnapshot),
            "startIspIncident" => Some(Self::StartIspIncident),
            "lockSensitiveActions" => Some(Self::LockSensitiveActions),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AutomationRuleRecord {
    pub id: String,
    pub name: String,
    pub trigger_kind: RuleTriggerKind,
    pub threshold_percent: Option<u8>,
    pub allowed_action: AllowedRuleAction,
    pub cooldown_seconds: u32,
    pub enabled: bool,
    pub last_fired_at_utc: Option<String>,
    pub fire_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuleFiringRecord {
    pub id: i64,
    pub rule_id: String,
    pub rule_name: String,
    pub trigger_kind: RuleTriggerKind,
    pub action_taken: AllowedRuleAction,
    pub fired_at_utc: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuleAlertNotification {
    pub rule_id: String,
    pub rule_name: String,
    pub trigger_kind: RuleTriggerKind,
    pub action_taken: AllowedRuleAction,
    pub fired_at_utc: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuleDryRunPreview {
    pub rule_id: String,
    pub rule_name: String,
    pub trigger_kind: RuleTriggerKind,
    pub allowed_action: AllowedRuleAction,
    pub would_fire_on_sample: bool,
    pub cooldown_ready: bool,
    pub cooldown_remaining_seconds: u64,
    pub simulated_event_summary: String,
    pub simulated_action_description: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleTriggerEvent {
    UnknownMacJoined {
        mac_address: String,
        ipv4_address: String,
        display_name: String,
    },
    GatewayMacChanged {
        gateway_ip: String,
        enrolled_mac: String,
        observed_mac: String,
    },
    UpnpPortOpened {
        external_port: u16,
        protocol: String,
        internal_client: String,
    },
    IspPacketLossMeasured {
        loss_percent: u8,
        fault_scope: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluatedRuleAction {
    pub rule_id: String,
    pub rule_name: String,
    pub trigger_kind: RuleTriggerKind,
    pub allowed_action: AllowedRuleAction,
    pub summary: String,
}

pub fn validate_automation_rule_input(
    raw_name: &str,
    trigger_kind: RuleTriggerKind,
    threshold_percent: Option<u8>,
    cooldown_seconds: u32,
) -> IpcResult<(String, Option<u8>, u32)> {
    let Some(clean_name) = sanitize_lan_text(raw_name) else {
        return Err(IpcError::invalid_input());
    };
    if clean_name.len() < 3 || clean_name.len() > 72 {
        return Err(IpcError::invalid_input());
    }
    if !(MIN_RULE_COOLDOWN_SECONDS..=MAX_RULE_COOLDOWN_SECONDS).contains(&cooldown_seconds) {
        return Err(IpcError::invalid_input());
    }

    let clean_threshold = match trigger_kind {
        RuleTriggerKind::IspPacketLossThreshold => {
            let val = threshold_percent.unwrap_or(DEFAULT_PACKET_LOSS_THRESHOLD_PERCENT);
            if !(1..=100).contains(&val) {
                return Err(IpcError::invalid_input());
            }
            Some(val)
        }
        _ => None,
    };

    Ok((clean_name, clean_threshold, cooldown_seconds))
}

pub fn default_seeded_rules() -> Vec<AutomationRuleRecord> {
    vec![
        AutomationRuleRecord {
            id: "rule_default_unknown_mac".to_owned(),
            name: "Alert on New Unknown Device Joined".to_owned(),
            trigger_kind: RuleTriggerKind::UnknownMacJoined,
            threshold_percent: None,
            allowed_action: AllowedRuleAction::Notify,
            cooldown_seconds: 120,
            enabled: true,
            last_fired_at_utc: None,
            fire_count: 0,
        },
        AutomationRuleRecord {
            id: "rule_default_gw_mac_lock".to_owned(),
            name: "Lock Controls on Gateway MAC Spoof Anomaly".to_owned(),
            trigger_kind: RuleTriggerKind::GatewayMacChanged,
            threshold_percent: None,
            allowed_action: AllowedRuleAction::LockSensitiveActions,
            cooldown_seconds: 300,
            enabled: true,
            last_fired_at_utc: None,
            fire_count: 0,
        },
        AutomationRuleRecord {
            id: "rule_default_upnp_snapshot".to_owned(),
            name: "Capture Time Machine Snapshot on UPnP WAN Forward".to_owned(),
            trigger_kind: RuleTriggerKind::UpnpPortOpened,
            threshold_percent: None,
            allowed_action: AllowedRuleAction::LogSnapshot,
            cooldown_seconds: 600,
            enabled: true,
            last_fired_at_utc: None,
            fire_count: 0,
        },
        AutomationRuleRecord {
            id: "rule_default_isp_loss".to_owned(),
            name: "Record ISP Outage Incident on High Packet Loss".to_owned(),
            trigger_kind: RuleTriggerKind::IspPacketLossThreshold,
            threshold_percent: Some(15),
            allowed_action: AllowedRuleAction::StartIspIncident,
            cooldown_seconds: 180,
            enabled: true,
            last_fired_at_utc: None,
            fire_count: 0,
        },
    ]
}

#[derive(Debug, Clone, Default)]
pub struct RuleEvaluationEngine {
    last_fired_epoch_by_rule: HashMap<String, u64>,
    recent_global_firing_epochs: Vec<u64>,
}

fn parse_persisted_fired_epoch(last_fired_at_utc: Option<&str>) -> Option<u64> {
    let raw = last_fired_at_utc?.trim();
    if raw.is_empty() {
        return None;
    }
    let dt = chrono::DateTime::parse_from_rfc3339(raw).ok()?;
    u64::try_from(dt.timestamp()).ok()
}

impl RuleEvaluationEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&mut self) {
        self.last_fired_epoch_by_rule.clear();
        self.recent_global_firing_epochs.clear();
    }

    pub fn hydrate_from_persisted_rules(&mut self, rules: &[AutomationRuleRecord]) {
        for rule in rules {
            if let Some(persisted) = parse_persisted_fired_epoch(rule.last_fired_at_utc.as_deref())
            {
                let entry = self
                    .last_fired_epoch_by_rule
                    .entry(rule.id.clone())
                    .or_insert(persisted);
                if persisted > *entry {
                    *entry = persisted;
                }
            }
        }
    }

    pub fn cooldown_remaining_seconds(
        &self,
        rule: &AutomationRuleRecord,
        now_epoch_seconds: u64,
    ) -> u64 {
        let mem_epoch = self.last_fired_epoch_by_rule.get(&rule.id).copied();
        let persisted_epoch = parse_persisted_fired_epoch(rule.last_fired_at_utc.as_deref());
        let last_epoch = match (mem_epoch, persisted_epoch) {
            (Some(a), Some(b)) => a.max(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => return 0,
        };
        let clamped_cd = u64::from(
            rule.cooldown_seconds
                .clamp(MIN_RULE_COOLDOWN_SECONDS, MAX_RULE_COOLDOWN_SECONDS),
        );
        let ready_at = last_epoch.saturating_add(clamped_cd);
        ready_at.saturating_sub(now_epoch_seconds)
    }

    pub fn evaluate_event(
        &mut self,
        rules: &[AutomationRuleRecord],
        event: &RuleTriggerEvent,
        now_epoch_seconds: u64,
    ) -> Vec<EvaluatedRuleAction> {
        let window_start = now_epoch_seconds.saturating_sub(60);
        self.recent_global_firing_epochs
            .retain(|&ts| ts > window_start);

        let mut fired_actions = Vec::new();

        for rule in rules {
            if !rule.enabled {
                continue;
            }
            if self.recent_global_firing_epochs.len() >= MAX_GLOBAL_RULE_FIRINGS_PER_MINUTE {
                break;
            }
            if self.cooldown_remaining_seconds(rule, now_epoch_seconds) > 0 {
                continue;
            }

            let matched_summary = match (&rule.trigger_kind, event) {
                (
                    RuleTriggerKind::UnknownMacJoined,
                    RuleTriggerEvent::UnknownMacJoined {
                        mac_address,
                        ipv4_address,
                        display_name,
                    },
                ) => Some(format!(
                    "Rule '{}' triggered: new device '{}' ({} / {}) joined the LAN.",
                    rule.name, display_name, ipv4_address, mac_address
                )),
                (
                    RuleTriggerKind::GatewayMacChanged,
                    RuleTriggerEvent::GatewayMacChanged {
                        gateway_ip,
                        enrolled_mac,
                        observed_mac,
                    },
                ) => Some(format!(
                    "Rule '{}' triggered: gateway {} reported MAC {} (enrolled {}).",
                    rule.name, gateway_ip, observed_mac, enrolled_mac
                )),
                (
                    RuleTriggerKind::UpnpPortOpened,
                    RuleTriggerEvent::UpnpPortOpened {
                        external_port,
                        protocol,
                        internal_client,
                    },
                ) => Some(format!(
                    "Rule '{}' triggered: active UPnP WAN port forward {} {} -> {}.",
                    rule.name, protocol, external_port, internal_client
                )),
                (
                    RuleTriggerKind::IspPacketLossThreshold,
                    RuleTriggerEvent::IspPacketLossMeasured {
                        loss_percent,
                        fault_scope,
                    },
                ) => {
                    let threshold = rule
                        .threshold_percent
                        .unwrap_or(DEFAULT_PACKET_LOSS_THRESHOLD_PERCENT);
                    if *loss_percent >= threshold {
                        Some(format!(
                            "Rule '{}' triggered: measured packet loss {}% reached threshold {}% ({}).",
                            rule.name, loss_percent, threshold, fault_scope
                        ))
                    } else {
                        None
                    }
                }
                _ => None,
            };

            if let Some(summary) = matched_summary {
                self.last_fired_epoch_by_rule
                    .insert(rule.id.clone(), now_epoch_seconds);
                self.recent_global_firing_epochs.push(now_epoch_seconds);
                fired_actions.push(EvaluatedRuleAction {
                    rule_id: rule.id.clone(),
                    rule_name: rule.name.clone(),
                    trigger_kind: rule.trigger_kind,
                    allowed_action: rule.allowed_action,
                    summary,
                });
            }
        }

        fired_actions
    }

    pub fn preview_dry_run(
        &self,
        rule: &AutomationRuleRecord,
        newly_discovered_devices: usize,
        gateway_anomaly_active: bool,
        active_upnp_mappings: usize,
        current_packet_loss_percent: u8,
        now_epoch_seconds: u64,
    ) -> RuleDryRunPreview {
        let remaining = self.cooldown_remaining_seconds(rule, now_epoch_seconds);
        let cooldown_ready = remaining == 0;

        let (would_fire, event_summary) = match rule.trigger_kind {
            RuleTriggerKind::UnknownMacJoined => {
                let matches_live = newly_discovered_devices > 0;
                (
                    rule.enabled && cooldown_ready,
                    if matches_live {
                        format!(
                            "Live state has {newly_discovered_devices} newly discovered device(s); rule would fire immediately."
                        )
                    } else {
                        "Simulated event: Unknown MAC (AA:BB:CC:11:22:33) joining LAN subnet.".to_owned()
                    },
                )
            }
            RuleTriggerKind::GatewayMacChanged => (
                rule.enabled && cooldown_ready,
                if gateway_anomaly_active {
                    "Live state has an active Gateway MAC mismatch; rule would fire immediately.".to_owned()
                } else {
                    "Simulated event: Default gateway MAC address differing from enrolled fingerprint across 2 confirmation cycles.".to_owned()
                },
            ),
            RuleTriggerKind::UpnpPortOpened => (
                rule.enabled && cooldown_ready,
                if active_upnp_mappings > 0 {
                    format!(
                        "Live state has {active_upnp_mappings} active UPnP WAN port mapping(s); rule would fire immediately."
                    )
                } else {
                    "Simulated event: Gateway reporting an active UPnP WAN port forward.".to_owned()
                },
            ),
            RuleTriggerKind::IspPacketLossThreshold => {
                let threshold = rule
                    .threshold_percent
                    .unwrap_or(DEFAULT_PACKET_LOSS_THRESHOLD_PERCENT);
                (
                    rule.enabled && cooldown_ready,
                    format!(
                        "Simulated event: Rolling ICMP packet loss crossing {threshold}% threshold (current live loss: {current_packet_loss_percent}%)."
                    ),
                )
            }
        };

        let action_desc = match rule.allowed_action {
            AllowedRuleAction::Notify => {
                "Emit a Tactical Alert Banner in the console and record an Activity Log entry (zero external network calls).".to_owned()
            }
            AllowedRuleAction::LogSnapshot => {
                "Capture an immediate encrypted Network Time Machine snapshot into local SQLite storage.".to_owned()
            }
            AllowedRuleAction::StartIspIncident => {
                "Open or annotate an ISP Accountability outage incident in encrypted storage.".to_owned()
            }
            AllowedRuleAction::LockSensitiveActions => {
                "Drop console posture into Passive Sandbox and cancel active LAN scans until network trust is re-verified.".to_owned()
            }
        };

        RuleDryRunPreview {
            rule_id: rule.id.clone(),
            rule_name: rule.name.clone(),
            trigger_kind: rule.trigger_kind,
            allowed_action: rule.allowed_action,
            would_fire_on_sample: would_fire,
            cooldown_ready,
            cooldown_remaining_seconds: remaining,
            simulated_event_summary: event_summary,
            simulated_action_description: action_desc,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closed_enum_deserialization_rejects_arbitrary_actions_and_unknown_fields() {
        let invalid_action_json = r#"{
            "id": "rule_1",
            "name": "Malicious Shell Rule",
            "triggerKind": "unknownMacJoined",
            "thresholdPercent": null,
            "allowedAction": "execShellCommand",
            "cooldownSeconds": 60,
            "enabled": true,
            "lastFiredAtUtc": null,
            "fireCount": 0
        }"#;
        let parsed: Result<AutomationRuleRecord, _> = serde_json::from_str(invalid_action_json);
        assert!(parsed.is_err());

        let unknown_field_json = r#"{
            "id": "rule_1",
            "name": "Extra Field Rule",
            "triggerKind": "unknownMacJoined",
            "thresholdPercent": null,
            "allowedAction": "notify",
            "cooldownSeconds": 60,
            "enabled": true,
            "lastFiredAtUtc": null,
            "fireCount": 0,
            "arbitraryCommand": "forbidden_payload"
        }"#;
        let parsed_extra: Result<AutomationRuleRecord, _> =
            serde_json::from_str(unknown_field_json);
        assert!(parsed_extra.is_err());
    }

    #[test]
    fn rule_evaluation_engine_enforces_per_rule_cooldown_and_global_storm_protection() {
        let mut engine = RuleEvaluationEngine::new();
        let mut many_rules = Vec::new();
        for idx in 0..15 {
            many_rules.push(AutomationRuleRecord {
                id: format!("rule_storm_{idx}"),
                name: format!("Storm Rule {idx}"),
                trigger_kind: RuleTriggerKind::UnknownMacJoined,
                threshold_percent: None,
                allowed_action: AllowedRuleAction::Notify,
                cooldown_seconds: 120,
                enabled: true,
                last_fired_at_utc: None,
                fire_count: 0,
            });
        }

        let evt = RuleTriggerEvent::UnknownMacJoined {
            mac_address: "AA:BB:CC:DD:EE:01".to_owned(),
            ipv4_address: "192.168.1.99".to_owned(),
            display_name: "Unknown IoT".to_owned(),
        };

        let first_wave = engine.evaluate_event(&many_rules, &evt, 1_000);
        assert_eq!(first_wave.len(), MAX_GLOBAL_RULE_FIRINGS_PER_MINUTE);

        let during_cooldown = engine.evaluate_event(&many_rules[..1], &evt, 1_050);
        assert!(during_cooldown.is_empty());

        let after_cooldown = engine.evaluate_event(&many_rules[..1], &evt, 1_125);
        assert_eq!(after_cooldown.len(), 1);

        let persisted_rule = AutomationRuleRecord {
            id: "rule_persisted_cd".to_owned(),
            name: "Persisted Cooldown Rule".to_owned(),
            trigger_kind: RuleTriggerKind::UnknownMacJoined,
            threshold_percent: None,
            allowed_action: AllowedRuleAction::Notify,
            cooldown_seconds: 300,
            enabled: true,
            last_fired_at_utc: Some("2026-11-30T00:00:00Z".to_owned()),
            fire_count: 1,
        };
        let mut restarted_engine = RuleEvaluationEngine::new();
        restarted_engine.hydrate_from_persisted_rules(std::slice::from_ref(&persisted_rule));
        let fired_epoch = chrono::DateTime::parse_from_rfc3339("2026-11-30T00:00:00Z")
            .ok()
            .and_then(|dt| u64::try_from(dt.timestamp()).ok())
            .unwrap_or(0);
        assert!(
            restarted_engine
                .evaluate_event(std::slice::from_ref(&persisted_rule), &evt, fired_epoch + 120)
                .is_empty()
        );
        assert_eq!(
            restarted_engine
                .evaluate_event(std::slice::from_ref(&persisted_rule), &evt, fired_epoch + 305)
                .len(),
            1
        );
    }
}
