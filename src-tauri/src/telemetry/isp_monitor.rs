use crate::network::icmp::probe_any_ipv4_icmp_echo;
use aegis_core::{IspHealthSample, IspMonitorStatusSnapshot, IspOutageIncidentRecord};
use std::collections::VecDeque;
use std::net::Ipv4Addr;

const MAX_RECENT_ISP_SAMPLES: usize = 30;
const ISP_ICMP_TIMEOUT_MS: u32 = 900;
const HEALTHY_RECOVERY_CYCLES_REQUIRED: u8 = 2;

#[derive(Debug, Clone)]
pub struct PendingIncidentUpdate {
    pub started_new: Option<(String, u8, String, String)>,
    pub updated_ongoing: Option<(i64, u64, u8, String)>,
    pub closed_existing: Option<(i64, String, u64, u8, String)>,
    pub close_all_ongoing_at_utc: Option<(String, u64)>,
    pub measured_loss_percent: u8,
    pub fault_scope: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleIncidentMutation {
    AnnotateExisting {
        incident_id: i64,
        duration_seconds: u64,
        peak_loss_percent: u8,
        summary: String,
    },
    OpenNew {
        started_at_utc: String,
        peak_loss_percent: u8,
        fault_scope: String,
        summary: String,
    },
}

#[derive(Debug, Clone)]
pub struct IspMonitorRuntime {
    is_running: bool,
    last_checked_at_utc: Option<String>,
    gateway_ipv4: Option<String>,
    samples: VecDeque<IspHealthSample>,
    total_probes_sent: u32,
    total_probes_lost: u32,
    active_incident: Option<IspOutageIncidentRecord>,
    active_incident_started_epoch: Option<u64>,
    consecutive_healthy_cycles: u8,
}

impl Default for IspMonitorRuntime {
    fn default() -> Self {
        Self::new_paused()
    }
}

impl IspMonitorRuntime {
    pub fn new_paused() -> Self {
        Self {
            is_running: false,
            last_checked_at_utc: None,
            gateway_ipv4: None,
            samples: VecDeque::with_capacity(MAX_RECENT_ISP_SAMPLES),
            total_probes_sent: 0,
            total_probes_lost: 0,
            active_incident: None,
            active_incident_started_epoch: None,
            consecutive_healthy_cycles: 0,
        }
    }

    pub fn is_running(&self) -> bool {
        self.is_running
    }

    pub fn start(&mut self, gateway_ipv4: Option<String>) {
        self.is_running = true;
        if gateway_ipv4.is_some() {
            self.gateway_ipv4 = gateway_ipv4;
        }
    }

    pub fn stop_and_pause(&mut self) {
        self.is_running = false;
    }

    pub fn reset_on_lock(&mut self) {
        self.is_running = false;
        self.samples.clear();
        self.active_incident = None;
        self.active_incident_started_epoch = None;
        self.consecutive_healthy_cycles = 0;
    }

    pub fn bind_active_incident_id(&mut self, id: i64) {
        if let Some(ref mut inc) = self.active_incident {
            inc.id = id;
        }
    }

    pub fn attach_or_create_rule_incident(
        &mut self,
        existing_ongoing_db: Option<IspOutageIncidentRecord>,
        rule_name: &str,
        rule_summary: &str,
        now_utc: &str,
        now_epoch_seconds: u64,
        fallback_loss_percent: u8,
    ) -> RuleIncidentMutation {
        self.consecutive_healthy_cycles = 0;
        let effective_loss = self
            .compute_rolling_loss_percent()
            .max(fallback_loss_percent)
            .max(15);

        if self.active_incident.is_none() {
            if let Some(db_inc) = existing_ongoing_db {
                self.active_incident_started_epoch =
                    Some(now_epoch_seconds.saturating_sub(db_inc.duration_seconds));
                self.active_incident = Some(db_inc);
            }
        }

        let rule_tag = format!("[Rule: {rule_name}]");

        if let Some(ref mut active) = self.active_incident {
            let started_epoch = self
                .active_incident_started_epoch
                .unwrap_or(now_epoch_seconds);
            active.duration_seconds = now_epoch_seconds.saturating_sub(started_epoch).max(10);
            active.peak_loss_percent = active.peak_loss_percent.max(effective_loss);
            if !active.summary.contains(&rule_tag) {
                active.summary = format!("{} {}", active.summary, rule_tag);
            }
            return RuleIncidentMutation::AnnotateExisting {
                incident_id: active.id,
                duration_seconds: active.duration_seconds,
                peak_loss_percent: active.peak_loss_percent,
                summary: active.summary.clone(),
            };
        }

        let fault_scope = "Upstream ISP Line (Rule Flagged)".to_owned();
        let summary = format!("{rule_summary} {rule_tag}");
        self.active_incident_started_epoch = Some(now_epoch_seconds);
        self.active_incident = Some(IspOutageIncidentRecord {
            id: 0,
            started_at_utc: now_utc.to_owned(),
            ended_at_utc: None,
            duration_seconds: 10,
            peak_loss_percent: effective_loss,
            fault_scope: fault_scope.clone(),
            summary: summary.clone(),
        });

        RuleIncidentMutation::OpenNew {
            started_at_utc: now_utc.to_owned(),
            peak_loss_percent: effective_loss,
            fault_scope,
            summary,
        }
    }

    pub fn snapshot(&self) -> IspMonitorStatusSnapshot {
        let latest = self.samples.back();
        let gateway_latency_ms = latest.and_then(|s| s.gateway_latency_ms);
        let public_dns_latency_ms = latest.and_then(|s| {
            match (s.cloudflare_latency_ms, s.quad9_latency_ms) {
                (Some(cf), Some(q9)) => Some(cf.min(q9)),
                (Some(cf), None) => Some(cf),
                (None, Some(q9)) => Some(q9),
                (None, None) => None,
            }
        });

        let jitter_ms = self.compute_rolling_jitter_ms();
        let rolling_packet_loss_percent = self.compute_rolling_loss_percent();

        IspMonitorStatusSnapshot {
            is_running: self.is_running,
            last_checked_at_utc: self.last_checked_at_utc.clone(),
            gateway_ipv4: self.gateway_ipv4.clone(),
            gateway_latency_ms,
            public_dns_latency_ms,
            jitter_ms,
            rolling_packet_loss_percent,
            total_probes_sent: self.total_probes_sent,
            total_probes_lost: self.total_probes_lost,
            active_incident: self.active_incident.clone(),
            recent_samples: self.samples.iter().cloned().collect(),
        }
    }

    fn compute_rolling_jitter_ms(&self) -> u32 {
        let dns_rtts: Vec<u32> = self
            .samples
            .iter()
            .filter_map(|s| s.cloudflare_latency_ms.or(s.quad9_latency_ms))
            .collect();
        if dns_rtts.len() < 2 {
            return 0;
        }
        let mut total_diff = 0u32;
        for pair in dns_rtts.windows(2) {
            total_diff = total_diff.saturating_add(pair[0].abs_diff(pair[1]));
        }
        total_diff / ((dns_rtts.len() - 1) as u32).max(1)
    }

    fn compute_rolling_loss_percent(&self) -> u8 {
        if self.samples.is_empty() {
            return 0;
        }
        let mut sent = 0u32;
        let mut lost = 0u32;
        for sample in &self.samples {
            sent = sent.saturating_add(2);
            if sample.cloudflare_latency_ms.is_none() {
                lost = lost.saturating_add(1);
            }
            if sample.quad9_latency_ms.is_none() {
                lost = lost.saturating_add(1);
            }
        }
        (lost * 100).checked_div(sent).unwrap_or(0).min(100) as u8
    }

    pub fn record_probe_sample(
        &mut self,
        gateway_ip: Option<Ipv4Addr>,
        gateway_rtt: Option<u32>,
        cloudflare_rtt: Option<u32>,
        quad9_rtt: Option<u32>,
        now_utc: String,
        now_epoch_seconds: u64,
    ) -> PendingIncidentUpdate {
        if let Some(ip) = gateway_ip {
            self.gateway_ipv4 = Some(ip.to_string());
        }
        self.last_checked_at_utc = Some(now_utc.clone());

        let gw_expected = gateway_ip.is_some();
        let gateway_reachable = !gw_expected || gateway_rtt.is_some();
        let upstream_reachable = cloudflare_rtt.is_some() || quad9_rtt.is_some();

        self.total_probes_sent = self.total_probes_sent.saturating_add(2);
        if cloudflare_rtt.is_none() {
            self.total_probes_lost = self.total_probes_lost.saturating_add(1);
        }
        if quad9_rtt.is_none() {
            self.total_probes_lost = self.total_probes_lost.saturating_add(1);
        }

        if self.samples.len() >= MAX_RECENT_ISP_SAMPLES {
            self.samples.pop_front();
        }
        self.samples.push_back(IspHealthSample {
            sampled_at_utc: now_utc.clone(),
            gateway_latency_ms: gateway_rtt.map(|ms| ms.max(1)),
            cloudflare_latency_ms: cloudflare_rtt.map(|ms| ms.max(1)),
            quad9_latency_ms: quad9_rtt.map(|ms| ms.max(1)),
            gateway_reachable,
            upstream_reachable,
        });

        let rolling_loss = self.compute_rolling_loss_percent();
        let probe_loss = match (cloudflare_rtt.is_some(), quad9_rtt.is_some()) {
            (true, true) => 0u8,
            (true, false) | (false, true) => 50u8,
            (false, false) => 100u8,
        };
        let effective_loss = rolling_loss.max(probe_loss);

        let fault_scope = if !gateway_reachable {
            "Gateway / Local Wi-Fi".to_owned()
        } else if !upstream_reachable || effective_loss >= 15 {
            "Upstream ISP Line".to_owned()
        } else {
            "Healthy Line".to_owned()
        };

        let is_degraded = !gateway_reachable || !upstream_reachable || probe_loss >= 50;
        let gw_label = self
            .gateway_ipv4
            .clone()
            .unwrap_or_else(|| "local gateway".to_owned());

        let mut update = PendingIncidentUpdate {
            started_new: None,
            updated_ongoing: None,
            closed_existing: None,
            close_all_ongoing_at_utc: None,
            measured_loss_percent: if is_degraded { effective_loss } else { probe_loss },
            fault_scope: fault_scope.clone(),
        };

        if is_degraded {
            self.consecutive_healthy_cycles = 0;
            let base_summary = if !gateway_reachable {
                format!(
                    "Local gateway {} did not respond to ICMP echo ({}% upstream packet loss).",
                    gw_label, effective_loss
                )
            } else {
                format!(
                    "Gateway {} reachable ({} ms), but upstream DNS probes experienced {}% packet loss.",
                    gw_label,
                    gateway_rtt.unwrap_or(1).max(1),
                    effective_loss
                )
            };

            if let Some(ref mut active) = self.active_incident {
                let started_epoch = self
                    .active_incident_started_epoch
                    .unwrap_or(now_epoch_seconds);
                active.duration_seconds = now_epoch_seconds.saturating_sub(started_epoch).max(10);
                active.peak_loss_percent = active.peak_loss_percent.max(effective_loss);
                let preserved_rule_suffix = active
                    .summary
                    .find("[Rule:")
                    .map(|idx| active.summary[idx..].to_owned());
                active.summary = match preserved_rule_suffix {
                    Some(suffix) => format!("{base_summary} {suffix}"),
                    None => base_summary.clone(),
                };
                if active.id > 0 {
                    update.updated_ongoing = Some((
                        active.id,
                        active.duration_seconds,
                        active.peak_loss_percent,
                        active.summary.clone(),
                    ));
                }
            } else {
                self.active_incident_started_epoch = Some(now_epoch_seconds);
                self.active_incident = Some(IspOutageIncidentRecord {
                    id: 0,
                    started_at_utc: now_utc.clone(),
                    ended_at_utc: None,
                    duration_seconds: 10,
                    peak_loss_percent: effective_loss,
                    fault_scope: fault_scope.clone(),
                    summary: base_summary.clone(),
                });
                update.started_new = Some((now_utc, effective_loss, fault_scope, base_summary));
            }
        } else {
            self.consecutive_healthy_cycles = self.consecutive_healthy_cycles.saturating_add(1);
            if self.consecutive_healthy_cycles >= HEALTHY_RECOVERY_CYCLES_REQUIRED {
                let started_epoch = self
                    .active_incident_started_epoch
                    .take()
                    .unwrap_or(now_epoch_seconds);
                let computed_duration = now_epoch_seconds.saturating_sub(started_epoch).max(10);
                if let Some(mut finished) = self.active_incident.take() {
                    finished.ended_at_utc = Some(now_utc.clone());
                    finished.duration_seconds = computed_duration;
                    if finished.id > 0 {
                        update.closed_existing = Some((
                            finished.id,
                            now_utc.clone(),
                            finished.duration_seconds,
                            finished.peak_loss_percent,
                            finished.summary,
                        ));
                    }
                }
                update.close_all_ongoing_at_utc = Some((now_utc, computed_duration));
            }
        }

        update
    }
}

pub fn execute_isp_icmp_probes(
    gateway_ip: Option<Ipv4Addr>,
) -> (Option<u32>, Option<u32>, Option<u32>) {
    let gw_rtt = gateway_ip
        .filter(|ip| ip.is_private())
        .and_then(|ip| probe_any_ipv4_icmp_echo(ip, ISP_ICMP_TIMEOUT_MS));
    let cf_rtt = probe_any_ipv4_icmp_echo(Ipv4Addr::new(1, 1, 1, 1), ISP_ICMP_TIMEOUT_MS);
    let q9_rtt = probe_any_ipv4_icmp_echo(Ipv4Addr::new(9, 9, 9, 9), ISP_ICMP_TIMEOUT_MS);
    (gw_rtt, cf_rtt, q9_rtt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_incident_attaches_to_existing_incident_and_closes_after_two_healthy_cycles() {
        let mut monitor = IspMonitorRuntime::new_paused();
        let gw = Some(Ipv4Addr::new(192, 168, 1, 1));
        monitor.start(Some("192.168.1.1".to_owned()));

        let drop1 = monitor.record_probe_sample(
            gw,
            Some(1),
            None,
            None,
            "2026-11-30T10:00:00Z".to_owned(),
            1_000,
        );
        assert!(drop1.started_new.is_some());
        monitor.bind_active_incident_id(42);

        let rule_mut = monitor.attach_or_create_rule_incident(
            None,
            "Record ISP Outage Incident on High Packet Loss",
            "Rule triggered at 100% loss.",
            "2026-11-30T10:00:01Z",
            1_001,
            100,
        );
        assert!(matches!(
            rule_mut,
            RuleIncidentMutation::AnnotateExisting {
                incident_id: 42,
                ..
            }
        ));

        let healthy1 = monitor.record_probe_sample(
            gw,
            Some(1),
            Some(14),
            Some(18),
            "2026-11-30T10:00:10Z".to_owned(),
            1_010,
        );
        assert!(healthy1.closed_existing.is_none());
        assert!(monitor.snapshot().active_incident.is_some());

        let healthy2 = monitor.record_probe_sample(
            gw,
            Some(1),
            Some(15),
            Some(17),
            "2026-11-30T10:00:20Z".to_owned(),
            1_020,
        );
        assert!(healthy2.closed_existing.is_some());
        assert!(healthy2.close_all_ongoing_at_utc.is_some());
        assert!(monitor.snapshot().active_incident.is_none());
    }
}
