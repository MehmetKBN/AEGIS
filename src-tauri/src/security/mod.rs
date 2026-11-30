pub mod dpapi;
pub mod net_env;
pub mod session;
pub mod trust_guard;
pub mod vault;
pub mod win_hello;

use crate::network::icmp::probe_host_icmp_echo;
use crate::network::radar::{audit_gateway_upnp_port_mappings, audit_lan_open_ports};
use crate::network::tools::{
    execute_dns_benchmark, execute_visual_traceroute, execute_wake_on_lan,
};
use crate::network::{
    build_passive_seed_devices, DiscoveryScanControl, RawDiscoveredDeviceInput,
};
use crate::security::dpapi::restrict_path_to_current_user;
use crate::storage::PersistedRadarEvaluation;
use crate::telemetry::broker_client::{
    require_broker_response, send_broker_request, BrokerCallOutcome,
};
use crate::telemetry::collect_live_traffic_snapshot;
use crate::telemetry::geoip::LocalGeoIpEngine;
use crate::telemetry::isp_monitor::{
    execute_isp_icmp_probes, IspMonitorRuntime, RuleIncidentMutation,
};
use aegis_core::{
    compute_exposure_score, generate_devices_csv, generate_isp_accountability_pdf,
    generate_isp_incidents_csv, generate_router_hygiene_advisories,
    is_generic_placeholder_name, is_raw_ssdp_server_or_sdk_string, is_same_bounded_subnet,
    sanitize_lan_text, validate_automation_rule_input, validate_blockable_executable_path,
    validate_device_id, validate_idle_timeout_minutes, validate_pin_format, validate_request_id,
    validate_retention_days, validate_safe_identifier, validate_traceroute_target_ipv4,
    validate_wfp_rule_id, AllowedRuleAction, AppSettingsRecord, ArpAnomalyFinding,
    ArpAnomalyKind, ArpConsistencyStatus, ArpConsistencyTracker, AutomationRuleRecord,
    AutomationRulesOverviewResponse, BootstrapStateResponse, BrokerConnectionStatus,
    BrokerRequest, BrokerResponse, ClearFirewallRulesResponse, DeviceInventoryResponse,
    DiscoveredDeviceRecord, DnsBenchmarkResponse, ExportFileResponse, ExportFormat,
    HostOpenPortsInput, IpcError, IpcErrorCode, IpcResult, IspMonitorStatusSnapshot,
    IspOutageIncidentRecord, LiveNetworkSnapshot, ManagedWfpRule, PingDeviceResponse,
    PruneExpiredHistoryResponse, RadarSnapshotResponse, ReauthCredential,
    RuleAlertNotification, RuleDryRunPreview, RuleEvaluationEngine, RuleTriggerEvent,
    SecurityOverviewResponse, SendWakeOnLanResponse, SessionLockState,
    TimeMachineSnapshotDetail, TimeMachineSnapshotSummary, TracerouteResponse,
    TrafficSnapshotResponse, TrustPosture, UpdateDeviceMetadataRequest,
    UpsertAutomationRuleRequest, VaultProvisioningState, WindowsHelloAvailability,
    WorkspaceReadiness, APP_DISPLAY_NAME, DEFAULT_IDLE_TIMEOUT_MINUTES,
    RESET_CORRUPTED_VAULT_TOKEN, TARGET_ARCHITECTURE, WIPE_LOCAL_DATA_TOKEN,
};
use chrono::Utc;
use net_env::{read_interface_neighbor_table, read_local_adapter_identity};
use session::SessionController;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::plugin::{Builder as PluginBuilder, TauriPlugin};
use tauri::{Runtime, Url, WebviewWindow};
use trust_guard::TrustGuardRuntime;
use uuid::Uuid;
use vault::{PersistedPinLockoutState, VaultManager};
use win_hello::verify_user_with_windows_hello_for_window;
use zeroize::Zeroizing;

const UNEXPANDED_EXPORTS_HINT: &str = r"%LOCALAPPDATA%\AEGIS-LAN\exports";

#[derive(Debug, Clone)]
pub struct TrustedScanContext {
    pub network_id: String,
    pub interface_guid: String,
    pub gateway_ip: Ipv4Addr,
    pub gateway_mac: String,
    pub cancel_flag: Arc<AtomicBool>,
}

#[derive(Debug, Clone)]
pub struct SecurityAuditContext {
    pub network_id: String,
    pub interface_guid: String,
    pub host_ip: Ipv4Addr,
    pub prefix_len: u8,
    pub gateway_ip: Ipv4Addr,
    pub gateway_mac: String,
    pub devices: Vec<DiscoveredDeviceRecord>,
    pub cancel_flag: Arc<AtomicBool>,
}

#[derive(Debug)]
struct CoordinatedSecurityInner {
    vault: VaultManager,
    session: SessionController,
    trust_guard: TrustGuardRuntime,
    geoip_engine: LocalGeoIpEngine,
    arp_tracker: ArpConsistencyTracker,
    isp_monitor: IspMonitorRuntime,
    rule_engine: RuleEvaluationEngine,
    sandbox_locked_by_rule: bool,
    pending_rule_alerts: Vec<RuleAlertNotification>,
    last_periodic_snapshot_instant: Option<Instant>,
    last_isp_probe_instant: Option<Instant>,
    cached_windows_hello: WindowsHelloAvailability,
    active_posture: TrustPosture,
    cached_network: Option<LiveNetworkSnapshot>,
    cached_broker_status: BrokerConnectionStatus,
    cached_security_score: Option<u8>,
    cached_live_throughput_bps: u64,
    cached_active_socket_count: u32,
    cached_arp_status: ArpConsistencyStatus,
    cached_arp_anomalies: Vec<ArpAnomalyFinding>,
}

#[derive(Debug)]
pub struct RuntimeSecurityState {
    inner: Mutex<CoordinatedSecurityInner>,
    scan_control: DiscoveryScanControl,
    audit_in_flight: AtomicBool,
    traceroute_cancel_flag: Arc<AtomicBool>,
    traceroute_in_flight: AtomicBool,
}

impl Default for RuntimeSecurityState {
    fn default() -> Self {
        Self::new_fail_closed()
    }
}

impl RuntimeSecurityState {
    pub fn new_fail_closed() -> Self {
        let vault = VaultManager::from_local_app_data();
        let (_, timeout_mins) = vault.inspect_state();
        let persisted_lockout = vault.read_persisted_lockout_state();
        let geoip_engine = LocalGeoIpEngine::from_optional_base_dir(vault.base_dir());
        Self {
            inner: Mutex::new(CoordinatedSecurityInner {
                vault,
                session: SessionController::from_persisted_lockout(
                    timeout_mins,
                    &persisted_lockout,
                ),
                trust_guard: TrustGuardRuntime::default(),
                geoip_engine,
                arp_tracker: ArpConsistencyTracker::new(),
                isp_monitor: IspMonitorRuntime::new_paused(),
                rule_engine: RuleEvaluationEngine::new(),
                sandbox_locked_by_rule: false,
                pending_rule_alerts: Vec::new(),
                last_periodic_snapshot_instant: None,
                last_isp_probe_instant: None,
                cached_windows_hello: WindowsHelloAvailability::Available,
                active_posture: TrustPosture::PassiveSandbox,
                cached_network: None,
                cached_broker_status: BrokerConnectionStatus::Disconnected,
                cached_security_score: None,
                cached_live_throughput_bps: 0,
                cached_active_socket_count: 0,
                cached_arp_status: ArpConsistencyStatus::StandbySandbox,
                cached_arp_anomalies: Vec::new(),
            }),
            scan_control: DiscoveryScanControl::new(),
            audit_in_flight: AtomicBool::new(false),
            traceroute_cancel_flag: Arc::new(AtomicBool::new(false)),
            traceroute_in_flight: AtomicBool::new(false),
        }
    }

    pub fn with_isolated_dir(dir: PathBuf) -> Self {
        let vault = VaultManager::with_base_dir(dir);
        let (_, timeout_mins) = vault.inspect_state();
        let persisted_lockout = vault.read_persisted_lockout_state();
        let geoip_engine = LocalGeoIpEngine::from_optional_base_dir(vault.base_dir());
        Self {
            inner: Mutex::new(CoordinatedSecurityInner {
                vault,
                session: SessionController::from_persisted_lockout(
                    timeout_mins,
                    &persisted_lockout,
                ),
                trust_guard: TrustGuardRuntime::default(),
                geoip_engine,
                arp_tracker: ArpConsistencyTracker::new(),
                isp_monitor: IspMonitorRuntime::new_paused(),
                rule_engine: RuleEvaluationEngine::new(),
                sandbox_locked_by_rule: false,
                pending_rule_alerts: Vec::new(),
                last_periodic_snapshot_instant: None,
                last_isp_probe_instant: None,
                cached_windows_hello: WindowsHelloAvailability::Available,
                active_posture: TrustPosture::PassiveSandbox,
                cached_network: None,
                cached_broker_status: BrokerConnectionStatus::Disconnected,
                cached_security_score: None,
                cached_live_throughput_bps: 0,
                cached_active_socket_count: 0,
                cached_arp_status: ArpConsistencyStatus::StandbySandbox,
                cached_arp_anomalies: Vec::new(),
            }),
            scan_control: DiscoveryScanControl::new(),
            audit_in_flight: AtomicBool::new(false),
            traceroute_cancel_flag: Arc::new(AtomicBool::new(false)),
            traceroute_in_flight: AtomicBool::new(false),
        }
    }

    pub fn scan_control(&self) -> &DiscoveryScanControl {
        &self.scan_control
    }

    pub fn drain_pending_rule_alerts(&self) -> Vec<RuleAlertNotification> {
        let Ok(mut guard) = self.inner.lock() else {
            return Vec::new();
        };
        std::mem::take(&mut guard.pending_rule_alerts)
    }

    fn reset_unlocked_telemetry_caches(inner: &mut CoordinatedSecurityInner) {
        inner.active_posture = TrustPosture::PassiveSandbox;
        inner.cached_network = None;
        inner.trust_guard.clear_cached_posture();
        inner.arp_tracker.reset();
        inner.isp_monitor.reset_on_lock();
        inner.rule_engine.reset();
        inner.sandbox_locked_by_rule = false;
        inner.pending_rule_alerts.clear();
        inner.last_periodic_snapshot_instant = None;
        inner.last_isp_probe_instant = None;
        inner.cached_broker_status = BrokerConnectionStatus::Disconnected;
        inner.cached_security_score = None;
        inner.cached_live_throughput_bps = 0;
        inner.cached_active_socket_count = 0;
        inner.cached_arp_status = ArpConsistencyStatus::StandbySandbox;
        inner.cached_arp_anomalies.clear();
    }

    fn build_bootstrap_from_inner(
        &self,
        inner: &mut CoordinatedSecurityInner,
        correlation_id: Option<String>,
    ) -> BootstrapStateResponse {
        if inner.session.enforce_idle_timeout() {
            self.scan_control.cancel_active_scan();
            self.traceroute_cancel_flag.store(true, Ordering::SeqCst);
            Self::reset_unlocked_telemetry_caches(inner);
        }

        let (vault_state, persisted_timeout) = inner.vault.inspect_state();
        if !inner.session.is_unlocked() {
            self.scan_control.cancel_active_scan();
            self.traceroute_cancel_flag.store(true, Ordering::SeqCst);
            inner.session.set_idle_timeout_minutes(persisted_timeout);
            Self::reset_unlocked_telemetry_caches(inner);
        }

        let session_status = inner
            .session
            .snapshot_status(vault_state, inner.cached_windows_hello);
        let lock_state = session_status.lock_state;
        let readiness = match lock_state {
            SessionLockState::UnlockedStandard => {
                WorkspaceReadiness::unlocked_with_posture(inner.active_posture)
            }
            SessionLockState::Locked => WorkspaceReadiness::locked_defaults(),
        };

        BootstrapStateResponse {
            app_name: APP_DISPLAY_NAME.to_owned(),
            app_version: env!("CARGO_PKG_VERSION").to_owned(),
            target_arch: TARGET_ARCHITECTURE.to_owned(),
            trust_posture: inner.active_posture,
            session_lock_state: lock_state,
            session_status,
            broker_status: if lock_state == SessionLockState::UnlockedStandard {
                inner.cached_broker_status
            } else {
                BrokerConnectionStatus::Disconnected
            },
            security_score: if lock_state == SessionLockState::UnlockedStandard {
                inner.cached_security_score
            } else {
                None
            },
            live_throughput_bps: if lock_state == SessionLockState::UnlockedStandard {
                inner.cached_live_throughput_bps
            } else {
                0
            },
            active_socket_count: if lock_state == SessionLockState::UnlockedStandard {
                inner.cached_active_socket_count
            } else {
                0
            },
            sandbox_locked_by_rule: if lock_state == SessionLockState::UnlockedStandard {
                inner.sandbox_locked_by_rule
            } else {
                false
            },
            workspace_readiness: readiness,
            live_network: if lock_state == SessionLockState::UnlockedStandard {
                inner.cached_network.clone()
            } else {
                None
            },
            client_request_id: correlation_id,
        }
    }

    pub fn read_bootstrap_state(
        &self,
        raw_request_id: Option<&str>,
    ) -> IpcResult<BootstrapStateResponse> {
        let validated_id = match raw_request_id {
            Some(candidate) => {
                validate_request_id(candidate)?;
                Some(candidate.to_owned())
            }
            None => None,
        };

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| IpcError::internal_failure().with_correlation_id(validated_id.clone()))?;

        Ok(self.build_bootstrap_from_inner(&mut guard, validated_id))
    }

    fn record_pin_failure_and_persist(
        inner: &mut CoordinatedSecurityInner,
        now: Instant,
    ) -> IpcError {
        let err = inner.session.record_pin_failure(now);
        let persisted = inner.session.export_persisted_lockout_state(now);
        let _ = inner.vault.save_persisted_lockout_state(&persisted);
        err
    }

    fn hydrate_rule_cooldowns_on_inner(inner: &mut CoordinatedSecurityInner) {
        if let Ok(storage) = inner.session.storage_ref() {
            if let Ok(rules) = storage.list_automation_rules() {
                inner.rule_engine.hydrate_from_persisted_rules(&rules);
            }
        }
    }

    pub fn initialize_vault_and_unlock(
        &self,
        raw_pin: String,
        idle_timeout_minutes: Option<u32>,
    ) -> IpcResult<BootstrapStateResponse> {
        let pin = Zeroizing::new(raw_pin);
        validate_pin_format(&pin)?;
        let timeout = idle_timeout_minutes.unwrap_or(DEFAULT_IDLE_TIMEOUT_MINUTES);
        validate_idle_timeout_minutes(timeout)?;

        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        let vault_ref = guard.vault.clone();
        let master_key = vault_ref.initialize_new_vault(&pin, timeout)?;

        guard.session.activate_unlocked_session(
            &vault_ref,
            master_key,
            "VAULT_INITIALIZED",
            "Initialized DPAPI-wrapped master key and AES-256 storage.",
        )?;

        if let Ok(storage) = guard.session.storage_ref() {
            let current_settings = storage.read_app_settings().unwrap_or_default();
            let updated = AppSettingsRecord {
                retention_days: current_settings.retention_days,
                idle_timeout_minutes: timeout,
            };
            let _ = storage.update_app_settings(&updated);
        }

        Self::hydrate_rule_cooldowns_on_inner(&mut guard);
        self.refresh_trust_on_inner(&mut guard)?;
        Self::probe_broker_status_on_inner(&mut guard);
        Ok(self.build_bootstrap_from_inner(&mut guard, None))
    }

    pub fn unlock_with_pin(&self, raw_pin: String) -> IpcResult<BootstrapStateResponse> {
        let pin = Zeroizing::new(raw_pin);

        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        let now = Instant::now();
        guard.session.check_not_locked_out(now)?;

        if validate_pin_format(&pin).is_err() {
            return Err(Self::record_pin_failure_and_persist(&mut guard, now));
        }

        let matched = guard.vault.verify_pin_constant_time(&pin)?;
        if !matched {
            return Err(Self::record_pin_failure_and_persist(&mut guard, now));
        }

        let vault_ref = guard.vault.clone();
        let master_key = vault_ref.unwrap_master_key()?;
        guard.session.activate_unlocked_session(
            &vault_ref,
            master_key,
            "SESSION_UNLOCKED_PIN",
            "Session unlocked via local security PIN.",
        )?;

        Self::hydrate_rule_cooldowns_on_inner(&mut guard);
        self.refresh_trust_on_inner(&mut guard)?;
        Self::probe_broker_status_on_inner(&mut guard);
        Ok(self.build_bootstrap_from_inner(&mut guard, None))
    }

    pub fn unlock_with_windows_hello<R: Runtime>(
        &self,
        window: Option<&WebviewWindow<R>>,
    ) -> IpcResult<BootstrapStateResponse> {
        {
            let guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
            let (vault_state, _) = guard.vault.inspect_state();
            if vault_state == VaultProvisioningState::Uninitialized {
                return Err(IpcError::vault_setup_required());
            }
            if vault_state == VaultProvisioningState::Corrupted {
                return Err(IpcError::vault_corrupted());
            }
        }

        if let Err(err) = verify_user_with_windows_hello_for_window(
            window,
            "Unlock AEGIS // LAN local security console",
        ) {
            if err.code == IpcErrorCode::WindowsHelloUnavailable {
                if let Ok(mut guard) = self.inner.lock() {
                    guard.cached_windows_hello = WindowsHelloAvailability::NotConfigured;
                }
            }
            return Err(err);
        }

        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        guard.cached_windows_hello = WindowsHelloAvailability::Available;
        let vault_ref = guard.vault.clone();
        let master_key = vault_ref.unwrap_master_key()?;
        guard.session.activate_unlocked_session(
            &vault_ref,
            master_key,
            "SESSION_UNLOCKED_HELLO",
            "Session unlocked via Windows Hello verification.",
        )?;

        Self::hydrate_rule_cooldowns_on_inner(&mut guard);
        self.refresh_trust_on_inner(&mut guard)?;
        Self::probe_broker_status_on_inner(&mut guard);
        Ok(self.build_bootstrap_from_inner(&mut guard, None))
    }

    pub fn lock_session(&self) -> IpcResult<BootstrapStateResponse> {
        self.scan_control.cancel_active_scan();
        self.traceroute_cancel_flag.store(true, Ordering::SeqCst);
        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        if let Ok(storage) = guard.session.storage_ref() {
            let _ = storage.append_audit_log(
                "SESSION",
                "MANUAL_LOCK",
                "Session locked manually; database closed and master key zeroized.",
            );
        }
        guard.session.lock_immediately();
        Self::reset_unlocked_telemetry_caches(&mut guard);

        Ok(self.build_bootstrap_from_inner(&mut guard, None))
    }

    pub fn record_user_activity(&self) -> IpcResult<()> {
        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        if guard.session.enforce_idle_timeout() {
            self.scan_control.cancel_active_scan();
            Self::reset_unlocked_telemetry_caches(&mut guard);
            return Err(IpcError::session_locked());
        }
        if !guard.session.is_unlocked() {
            return Err(IpcError::session_locked());
        }
        guard.session.touch_activity();
        Ok(())
    }

    fn require_unlocked_inner(&self, inner: &mut CoordinatedSecurityInner) -> IpcResult<()> {
        if inner.session.enforce_idle_timeout() {
            self.scan_control.cancel_active_scan();
            Self::reset_unlocked_telemetry_caches(inner);
            return Err(IpcError::session_locked());
        }
        if !inner.session.is_unlocked() {
            return Err(IpcError::session_locked());
        }
        inner.session.touch_activity();
        Ok(())
    }

    fn probe_broker_status_on_inner(inner: &mut CoordinatedSecurityInner) {
        inner.cached_broker_status = match send_broker_request(&BrokerRequest::PingStatus {}) {
            BrokerCallOutcome::Connected(_) => BrokerConnectionStatus::Connected,
            BrokerCallOutcome::AccessDenied => BrokerConnectionStatus::AccessDenied,
            BrokerCallOutcome::Disconnected => BrokerConnectionStatus::Disconnected,
        };
    }

    fn refresh_trust_on_inner(&self, inner: &mut CoordinatedSecurityInner) -> IpcResult<()> {
        let mut tg = std::mem::take(&mut inner.trust_guard);
        let eval_res = match inner.session.storage_ref() {
            Ok(storage) => tg.evaluate_against_storage(storage),
            Err(err) => Err(err),
        };
        inner.trust_guard = tg;
        let evaluation = eval_res?;

        let effective_posture = if inner.sandbox_locked_by_rule {
            TrustPosture::PassiveSandbox
        } else {
            evaluation.posture
        };

        if effective_posture != TrustPosture::TrustedHome {
            self.scan_control.cancel_active_scan();
            if inner.isp_monitor.is_running() {
                inner.isp_monitor.stop_and_pause();
            }
            inner.arp_tracker.reset();
            inner.cached_arp_status = ArpConsistencyStatus::StandbySandbox;
            inner.cached_arp_anomalies.clear();
            inner.cached_security_score = None;
        } else if let (Some(ref net_id), Some(ref gw_ip), Some(ref gw_mac)) = (
            &evaluation.snapshot.matched_trusted_network_id,
            &evaluation.snapshot.gateway_ipv4,
            &evaluation.snapshot.gateway_mac,
        ) {
            if let Ok(storage) = inner.session.storage_ref() {
                if let Ok(existing) = storage.list_devices_for_network(net_id) {
                    if existing.is_empty() {
                        let seeds = build_passive_seed_devices(
                            &evaluation.snapshot.interface_guid,
                            gw_ip,
                            gw_mac,
                        );
                        let _ = storage.upsert_discovered_devices(net_id, &seeds, false);
                    }
                }
                if let Ok(Some(saved_eval)) = storage.load_radar_evaluation(net_id) {
                    inner.cached_security_score = Some(saved_eval.exposure_score);
                }
            }
        }

        inner.active_posture = effective_posture;
        inner.cached_network = Some(evaluation.snapshot);
        Ok(())
    }

    fn capture_snapshot_on_inner(
        inner: &mut CoordinatedSecurityInner,
        trigger_reason: &str,
    ) -> IpcResult<TimeMachineSnapshotSummary> {
        if inner.active_posture != TrustPosture::TrustedHome {
            return Err(IpcError::sandbox_restricted());
        }
        let Some(net_id) = inner
            .cached_network
            .as_ref()
            .and_then(|n| n.matched_trusted_network_id.clone())
        else {
            return Err(IpcError::sandbox_restricted());
        };
        let score = inner.cached_security_score;
        let socks = inner.cached_active_socket_count;
        let bps = inner.cached_live_throughput_bps;
        let storage = inner.session.storage_ref()?;
        let devices = storage.list_devices_for_network(&net_id)?;
        storage.insert_time_machine_snapshot(
            &net_id,
            trigger_reason,
            score,
            (socks, bps),
            &devices,
            None,
        )
    }

    fn evaluate_rule_events_on_inner(
        &self,
        inner: &mut CoordinatedSecurityInner,
        events: &[RuleTriggerEvent],
    ) {
        if events.is_empty() {
            return;
        }
        let rules = match inner.session.storage_ref() {
            Ok(storage) => storage.list_automation_rules().unwrap_or_default(),
            Err(_) => return,
        };
        if rules.is_empty() {
            return;
        }
        inner.rule_engine.hydrate_from_persisted_rules(&rules);

        let now_epoch = u64::try_from(Utc::now().timestamp().max(0)).unwrap_or(0);
        let mut fired_batch = Vec::new();
        for evt in events {
            let actions = inner.rule_engine.evaluate_event(&rules, evt, now_epoch);
            fired_batch.extend(actions);
        }

        for action in fired_batch {
            let fired_at_utc = if let Ok(storage) = inner.session.storage_ref() {
                let rec = storage.record_rule_firing(
                    &action.rule_id,
                    &action.rule_name,
                    action.trigger_kind,
                    action.allowed_action,
                    &action.summary,
                );
                let _ = storage.append_audit_log(
                    "RULES",
                    action.allowed_action.as_db_str(),
                    &action.summary,
                );
                rec.map(|r| r.fired_at_utc)
                    .unwrap_or_else(|_| Utc::now().to_rfc3339())
            } else {
                Utc::now().to_rfc3339()
            };

            match action.allowed_action {
                AllowedRuleAction::Notify => {}
                AllowedRuleAction::LogSnapshot => {
                    let _ = Self::capture_snapshot_on_inner(inner, "RULE_ACTION_SNAPSHOT");
                }
                AllowedRuleAction::StartIspIncident => {
                    let existing_ongoing = inner
                        .session
                        .storage_ref()
                        .ok()
                        .and_then(|storage| storage.find_ongoing_isp_incident().ok().flatten());
                    let mutation = inner.isp_monitor.attach_or_create_rule_incident(
                        existing_ongoing,
                        &action.rule_name,
                        &action.summary,
                        &fired_at_utc,
                        now_epoch,
                        15,
                    );
                    if let Ok(storage) = inner.session.storage_ref() {
                        match mutation {
                            RuleIncidentMutation::AnnotateExisting {
                                incident_id,
                                duration_seconds,
                                peak_loss_percent,
                                summary,
                            } => {
                                if incident_id > 0 {
                                    let _ = storage.update_isp_incident(
                                        incident_id,
                                        None,
                                        duration_seconds,
                                        peak_loss_percent,
                                        &summary,
                                    );
                                }
                            }
                            RuleIncidentMutation::OpenNew {
                                started_at_utc,
                                peak_loss_percent,
                                fault_scope,
                                summary,
                            } => {
                                if let Ok(new_id) = storage.insert_isp_incident(
                                    &started_at_utc,
                                    None,
                                    10,
                                    peak_loss_percent,
                                    &fault_scope,
                                    &summary,
                                ) {
                                    inner.isp_monitor.bind_active_incident_id(new_id);
                                }
                            }
                        }
                    }
                }
                AllowedRuleAction::LockSensitiveActions => {
                    inner.sandbox_locked_by_rule = true;
                    inner.active_posture = TrustPosture::PassiveSandbox;
                    inner.isp_monitor.stop_and_pause();
                    self.scan_control.cancel_active_scan();
                    self.traceroute_cancel_flag.store(true, Ordering::SeqCst);
                }
            }

            inner.pending_rule_alerts.push(RuleAlertNotification {
                rule_id: action.rule_id,
                rule_name: action.rule_name,
                trigger_kind: action.trigger_kind,
                action_taken: action.allowed_action,
                fired_at_utc,
                summary: action.summary,
            });
        }
    }

    fn evaluate_arp_consistency_on_inner(
        &self,
        inner: &mut CoordinatedSecurityInner,
    ) {
        if inner.active_posture != TrustPosture::TrustedHome {
            inner.cached_arp_status = ArpConsistencyStatus::StandbySandbox;
            inner.cached_arp_anomalies.clear();
            return;
        }

        let Some(ref live_net) = inner.cached_network else {
            return;
        };
        let Some(ref gw_ip_str) = live_net.gateway_ipv4 else {
            return;
        };
        let Ok(gw_ip) = gw_ip_str.parse::<Ipv4Addr>() else {
            return;
        };
        let Some(ref gw_mac) = live_net.gateway_mac else {
            return;
        };
        let gw_ip_owned = gw_ip_str.clone();
        let gw_mac_owned = gw_mac.clone();

        let neighbors = read_interface_neighbor_table(&live_net.interface_guid);
        let outcome = inner
            .arp_tracker
            .evaluate_neighbor_snapshot(gw_ip, &gw_mac_owned, &neighbors);

        let mut rule_events = Vec::new();
        if let Ok(storage) = inner.session.storage_ref() {
            for alert in &outcome.newly_confirmed_alerts {
                let kind_label = match alert.kind {
                    ArpAnomalyKind::GatewayMacChanged => {
                        rule_events.push(RuleTriggerEvent::GatewayMacChanged {
                            gateway_ip: gw_ip_owned.clone(),
                            enrolled_mac: gw_mac_owned.clone(),
                            observed_mac: alert.signature_key.clone(),
                        });
                        "GATEWAY_MAC_CHANGED"
                    }
                    ArpAnomalyKind::DuplicateMacClaimed => "DUPLICATE_MAC_CLAIMED",
                    ArpAnomalyKind::RapidIpMacFlip => "IP_MAC_CONFLICT_FLIP",
                };
                let _ = storage.insert_radar_alert(alert.severity, kind_label, &alert.summary);
                let _ = storage.append_audit_log("RADAR", kind_label, &alert.summary);
            }
        }

        inner.cached_arp_status = outcome.status;
        inner.cached_arp_anomalies = outcome.active_anomalies;

        if !rule_events.is_empty() {
            self.evaluate_rule_events_on_inner(inner, &rule_events);
        }
    }

    fn verify_step_up_reauth<R: Runtime>(
        &self,
        reauth: &ReauthCredential,
        window: Option<&WebviewWindow<R>>,
        hello_prompt: &str,
    ) -> IpcResult<()> {
        match reauth {
            ReauthCredential::WindowsHello => {
                {
                    let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
                    self.require_unlocked_inner(&mut guard)?;
                }
                let res = verify_user_with_windows_hello_for_window(window, hello_prompt);
                if let Err(ref err) = res {
                    if err.code == IpcErrorCode::WindowsHelloUnavailable {
                        if let Ok(mut guard) = self.inner.lock() {
                            guard.cached_windows_hello = WindowsHelloAvailability::NotConfigured;
                        }
                    }
                }
                res
            }
            ReauthCredential::Pin { pin } => {
                let zeroized_pin = Zeroizing::new(pin.clone());
                let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
                self.require_unlocked_inner(&mut guard)?;
                let now = Instant::now();
                guard.session.check_not_locked_out(now)?;

                if validate_pin_format(&zeroized_pin).is_err() {
                    return Err(Self::record_pin_failure_and_persist(&mut guard, now));
                }
                let matched = guard.vault.verify_pin_constant_time(&zeroized_pin)?;
                if !matched {
                    return Err(Self::record_pin_failure_and_persist(&mut guard, now));
                }
                guard.session.reset_pin_failures();
                let _ = guard
                    .vault
                    .save_persisted_lockout_state(&PersistedPinLockoutState::default());
                Ok(())
            }
        }
    }

    pub fn read_security_overview(&self) -> IpcResult<SecurityOverviewResponse> {
        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        self.require_unlocked_inner(&mut guard)?;
        self.refresh_trust_on_inner(&mut guard)?;

        let storage = guard.session.storage_ref()?;
        let trusted_networks = storage.list_trusted_networks()?;
        let settings = storage.read_app_settings()?;
        let recent_audit_entries = storage.list_recent_audit_entries(20)?;
        let live_network = guard
            .cached_network
            .clone()
            .ok_or_else(IpcError::internal_failure)?;

        Ok(SecurityOverviewResponse {
            trust_posture: guard.active_posture,
            sandbox_locked_by_rule: guard.sandbox_locked_by_rule,
            live_network,
            trusted_networks,
            settings,
            recent_audit_entries,
        })
    }

    pub fn clear_rule_sandbox_lock<R: Runtime>(
        &self,
        reauth: ReauthCredential,
        window: Option<&WebviewWindow<R>>,
    ) -> IpcResult<SecurityOverviewResponse> {
        self.verify_step_up_reauth(
            &reauth,
            window,
            "Authorize unlocking the AEGIS // LAN Rule Sandbox after gateway ARP verification",
        )?;

        {
            let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
            self.require_unlocked_inner(&mut guard)?;

            let mut tg = std::mem::take(&mut guard.trust_guard);
            let eval_res = match guard.session.storage_ref() {
                Ok(storage) => tg.evaluate_against_storage(storage),
                Err(err) => Err(err),
            };
            guard.trust_guard = tg;
            let evaluation = eval_res?;

            if evaluation.posture != TrustPosture::TrustedHome {
                return Err(IpcError::sandbox_restricted());
            }

            let Some(ref gw_ip_str) = evaluation.snapshot.gateway_ipv4 else {
                return Err(IpcError::sandbox_restricted());
            };
            let gw_ip = gw_ip_str
                .parse::<Ipv4Addr>()
                .map_err(|_| IpcError::sandbox_restricted())?;
            let Some(ref gw_mac) = evaluation.snapshot.gateway_mac else {
                return Err(IpcError::sandbox_restricted());
            };
            let normalized_enrolled_mac = gw_mac.trim().to_ascii_uppercase();

            let neighbors = read_interface_neighbor_table(&evaluation.snapshot.interface_guid);
            let gw_neighbor_verified = neighbors
                .iter()
                .any(|(ip, mac)| *ip == gw_ip && mac.eq_ignore_ascii_case(&normalized_enrolled_mac))
                && !neighbors.iter().any(|(ip, mac)| {
                    *ip == gw_ip && !mac.eq_ignore_ascii_case(&normalized_enrolled_mac)
                });
            if !gw_neighbor_verified {
                return Err(IpcError::sandbox_restricted());
            }

            let mut fresh_tracker = ArpConsistencyTracker::new();
            let arp_outcome =
                fresh_tracker.evaluate_neighbor_snapshot(gw_ip, &normalized_enrolled_mac, &neighbors);
            if arp_outcome.status != ArpConsistencyStatus::HealthyVerified
                || !arp_outcome.active_anomalies.is_empty()
            {
                return Err(IpcError::sandbox_restricted());
            }

            guard.sandbox_locked_by_rule = false;
            guard.arp_tracker.reset();
            if let Ok(storage) = guard.session.storage_ref() {
                let _ = storage.append_audit_log(
                    "RULES",
                    "RULE_SANDBOX_UNLOCKED",
                    "Cleared automation rule sandbox lock after step-up authentication and healthy gateway ARP verification.",
                );
            }
            self.refresh_trust_on_inner(&mut guard)?;
        }

        self.read_security_overview()
    }

    pub fn enroll_current_network<R: Runtime>(
        &self,
        nickname: String,
        reauth: ReauthCredential,
        window: Option<&WebviewWindow<R>>,
    ) -> IpcResult<SecurityOverviewResponse> {
        self.verify_step_up_reauth(
            &reauth,
            window,
            "Authorize enrolling this network as a Trusted Home network in AEGIS // LAN",
        )?;

        {
            let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
            self.require_unlocked_inner(&mut guard)?;

            let mut tg = std::mem::take(&mut guard.trust_guard);
            let res = match guard.session.storage_ref() {
                Ok(storage) => tg.enroll_live_network(storage, &nickname),
                Err(err) => Err(err),
            };
            guard.trust_guard = tg;
            let eval = res?;
            guard.active_posture = eval.posture;
            guard.cached_network = Some(eval.snapshot);
            let _ = self.refresh_trust_on_inner(&mut guard);
        }

        self.read_security_overview()
    }

    pub fn revoke_trusted_network<R: Runtime>(
        &self,
        network_id: String,
        reauth: ReauthCredential,
        window: Option<&WebviewWindow<R>>,
    ) -> IpcResult<SecurityOverviewResponse> {
        validate_safe_identifier(&network_id, 64)?;
        self.verify_step_up_reauth(
            &reauth,
            window,
            "Confirm revoking Trusted Home status for this network in AEGIS // LAN",
        )?;

        self.scan_control.cancel_active_scan();
        {
            let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
            self.require_unlocked_inner(&mut guard)?;

            let mut tg = std::mem::take(&mut guard.trust_guard);
            let res = match guard.session.storage_ref() {
                Ok(storage) => tg.revoke_enrolled_network(storage, &network_id),
                Err(err) => Err(err),
            };
            guard.trust_guard = tg;
            let eval = res?;
            guard.active_posture = eval.posture;
            guard.cached_network = Some(eval.snapshot);
            let _ = self.refresh_trust_on_inner(&mut guard);
        }

        self.read_security_overview()
    }

    pub fn update_settings(
        &self,
        retention_days: u32,
        idle_timeout_minutes: u32,
    ) -> IpcResult<SecurityOverviewResponse> {
        validate_retention_days(retention_days)?;
        validate_idle_timeout_minutes(idle_timeout_minutes)?;

        {
            let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
            self.require_unlocked_inner(&mut guard)?;

            let record = AppSettingsRecord {
                retention_days,
                idle_timeout_minutes,
            };

            {
                let storage = guard.session.storage_ref()?;
                storage.update_app_settings(&record)?;
                storage.append_audit_log(
                    "SETTINGS",
                    "SETTINGS_UPDATED",
                    &format!(
                        "Updated retention to {retention_days} days and idle auto-lock to {idle_timeout_minutes} min."
                    ),
                )?;
            }

            guard
                .vault
                .update_persisted_idle_timeout(idle_timeout_minutes)?;
            guard.session.set_idle_timeout_minutes(idle_timeout_minutes);
        }

        self.read_security_overview()
    }

    pub fn wipe_local_data<R: Runtime>(
        &self,
        confirmation_token: String,
        reauth: ReauthCredential,
        window: Option<&WebviewWindow<R>>,
    ) -> IpcResult<SecurityOverviewResponse> {
        if confirmation_token.trim() != WIPE_LOCAL_DATA_TOKEN {
            return Err(IpcError::invalid_input());
        }

        self.verify_step_up_reauth(
            &reauth,
            window,
            "Confirm permanent deletion of local AEGIS // LAN history and saved networks",
        )?;

        self.scan_control.cancel_active_scan();
        let _ = send_broker_request(&BrokerRequest::RemoveAllManagedRules {});
        {
            let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
            self.require_unlocked_inner(&mut guard)?;
            {
                let storage = guard.session.storage_ref()?;
                storage.wipe_all_local_records()?;
            }
            guard.sandbox_locked_by_rule = false;
            guard.trust_guard.clear_cached_posture();
            guard.arp_tracker.reset();
            guard.isp_monitor.stop_and_pause();
            guard.rule_engine.reset();
            guard.cached_security_score = None;
            self.refresh_trust_on_inner(&mut guard)?;
        }

        self.read_security_overview()
    }

    pub fn reset_corrupted_vault(
        &self,
        confirmation_token: String,
    ) -> IpcResult<BootstrapStateResponse> {
        if confirmation_token.trim() != RESET_CORRUPTED_VAULT_TOKEN {
            return Err(IpcError::invalid_input());
        }

        self.scan_control.cancel_active_scan();
        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        let (vault_state, _) = guard.vault.inspect_state();
        if vault_state != VaultProvisioningState::Corrupted {
            return Err(IpcError::unauthorized_action());
        }

        guard.session.lock_immediately();
        guard.vault.remove_corrupted_storage_files()?;
        Self::reset_unlocked_telemetry_caches(&mut guard);

        Ok(self.build_bootstrap_from_inner(&mut guard, None))
    }

    pub fn list_devices(&self) -> IpcResult<DeviceInventoryResponse> {
        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        self.require_unlocked_inner(&mut guard)?;
        self.refresh_trust_on_inner(&mut guard)?;

        let posture = guard.active_posture;
        let matched_net_id = guard
            .cached_network
            .as_ref()
            .and_then(|n| n.matched_trusted_network_id.clone());

        let devices = match (posture, matched_net_id.as_deref()) {
            (TrustPosture::TrustedHome, Some(net_id)) => {
                let storage = guard.session.storage_ref()?;
                storage.list_devices_for_network(net_id)?
            }
            _ => Vec::new(),
        };

        Ok(DeviceInventoryResponse {
            network_id: matched_net_id,
            trust_posture: posture,
            is_scanning: self.scan_control.is_scanning(),
            devices,
        })
    }

    pub fn prepare_trusted_home_scan(&self) -> IpcResult<TrustedScanContext> {
        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        self.require_unlocked_inner(&mut guard)?;
        self.refresh_trust_on_inner(&mut guard)?;

        if guard.active_posture != TrustPosture::TrustedHome {
            return Err(IpcError::sandbox_restricted());
        }

        let Some(ref live_net) = guard.cached_network else {
            return Err(IpcError::sandbox_restricted());
        };

        if live_net.is_vpn_or_tunnel || !live_net.is_rfc1918 {
            return Err(IpcError::sandbox_restricted());
        }

        let Some(network_id) = live_net.matched_trusted_network_id.clone() else {
            return Err(IpcError::sandbox_restricted());
        };
        let Some(gw_ip_str) = live_net.gateway_ipv4.as_ref() else {
            return Err(IpcError::sandbox_restricted());
        };
        let gateway_ip = gw_ip_str
            .parse::<Ipv4Addr>()
            .map_err(|_| IpcError::sandbox_restricted())?;
        let Some(gateway_mac) = live_net.gateway_mac.clone() else {
            return Err(IpcError::sandbox_restricted());
        };

        let Some(cancel_flag) = self.scan_control.try_begin_scan() else {
            return Err(IpcError::from_code(IpcErrorCode::RateLimited));
        };

        Ok(TrustedScanContext {
            network_id,
            interface_guid: live_net.interface_guid.clone(),
            gateway_ip,
            gateway_mac,
            cancel_flag,
        })
    }

    pub fn persist_discovered_batch(
        &self,
        network_id: &str,
        batch: &[RawDiscoveredDeviceInput],
    ) -> IpcResult<DeviceInventoryResponse> {
        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        self.require_unlocked_inner(&mut guard)?;

        if guard.active_posture != TrustPosture::TrustedHome {
            return Err(IpcError::sandbox_restricted());
        }

        let active_net_id = guard
            .cached_network
            .as_ref()
            .and_then(|n| n.matched_trusted_network_id.clone());

        if active_net_id.as_deref() != Some(network_id) {
            return Err(IpcError::sandbox_restricted());
        }

        let devices = {
            let storage = guard.session.storage_ref()?;
            let updated = storage.upsert_discovered_devices(network_id, batch, true)?;
            let _ = storage.append_audit_log(
                "DISCOVERY",
                "LAN_SCAN_COMPLETED",
                &format!(
                    "Completed Trusted Home LAN discovery sweep ({} devices indexed).",
                    updated.len()
                ),
            );
            updated
        };

        let _ = Self::capture_snapshot_on_inner(&mut guard, "LAN_SCAN_COMPLETED");
        guard.last_periodic_snapshot_instant = Some(Instant::now());

        let new_device_events: Vec<RuleTriggerEvent> = devices
            .iter()
            .filter(|d| d.is_newly_discovered && !d.is_gateway && !d.is_this_host)
            .map(|d| RuleTriggerEvent::UnknownMacJoined {
                mac_address: d.mac_address.clone(),
                ipv4_address: d.ipv4_address.clone(),
                display_name: d.display_name.clone(),
            })
            .collect();
        if !new_device_events.is_empty() {
            self.evaluate_rule_events_on_inner(&mut guard, &new_device_events);
        }

        Ok(DeviceInventoryResponse {
            network_id: Some(network_id.to_owned()),
            trust_posture: guard.active_posture,
            is_scanning: false,
            devices,
        })
    }

    pub fn cancel_lan_scan(&self) -> IpcResult<DeviceInventoryResponse> {
        {
            let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
            self.require_unlocked_inner(&mut guard)?;
        }
        self.scan_control.cancel_active_scan();
        self.list_devices()
    }

    pub fn update_device_metadata(
        &self,
        req: UpdateDeviceMetadataRequest,
    ) -> IpcResult<DiscoveredDeviceRecord> {
        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        self.require_unlocked_inner(&mut guard)?;
        let storage = guard.session.storage_ref()?;
        let updated = storage.update_device_user_metadata(&req)?;
        let _ = storage.append_audit_log(
            "INVENTORY",
            "DEVICE_METADATA_UPDATED",
            &format!(
                "Updated metadata for '{}' ({}).",
                updated.display_name, updated.mac_address
            ),
        );
        Ok(updated)
    }

    pub fn ping_device(&self, device_id: String) -> IpcResult<PingDeviceResponse> {
        validate_device_id(&device_id)?;

        let (target_ip, interface_guid) = {
            let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
            self.require_unlocked_inner(&mut guard)?;
            self.refresh_trust_on_inner(&mut guard)?;

            if guard.active_posture != TrustPosture::TrustedHome {
                return Err(IpcError::sandbox_restricted());
            }

            let Some(ref live_net) = guard.cached_network else {
                return Err(IpcError::sandbox_restricted());
            };
            if live_net.is_vpn_or_tunnel || !live_net.is_rfc1918 {
                return Err(IpcError::sandbox_restricted());
            }
            let Some(ref active_net_id) = live_net.matched_trusted_network_id else {
                return Err(IpcError::sandbox_restricted());
            };

            let storage = guard.session.storage_ref()?;
            let Some(record) = storage.get_device_by_id(&device_id)? else {
                return Err(IpcError::invalid_input());
            };
            if &record.network_id != active_net_id {
                return Err(IpcError::sandbox_restricted());
            }

            let parsed_ip = record
                .ipv4_address
                .parse::<Ipv4Addr>()
                .map_err(|_| IpcError::invalid_input())?;

            (parsed_ip, live_net.interface_guid.clone())
        };

        let Some((host_ip, prefix_len, _)) = read_local_adapter_identity(&interface_guid) else {
            return Err(IpcError::sandbox_restricted());
        };

        if !is_same_bounded_subnet(host_ip, prefix_len, target_ip) {
            return Err(IpcError::sandbox_restricted());
        }

        let rtt = if target_ip == host_ip {
            Some(0)
        } else {
            probe_host_icmp_echo(target_ip, 1_000).map(|ms| ms.max(1))
        };
        let reachable = rtt.is_some();
        let checked_at_utc = Utc::now().to_rfc3339();

        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        self.require_unlocked_inner(&mut guard)?;
        let storage = guard.session.storage_ref()?;
        let updated_device =
            storage.update_device_ping_result(&device_id, reachable, rtt, &checked_at_utc)?;

        Ok(PingDeviceResponse {
            device_id,
            ipv4_address: target_ip.to_string(),
            reachable,
            latency_ms: rtt,
            checked_at_utc,
            updated_device,
        })
    }

    pub fn get_traffic_snapshot(&self) -> IpcResult<(TrafficSnapshotResponse, BootstrapStateResponse)> {
        let (mut geoip_clone, persisted_rules) = {
            let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
            self.require_unlocked_inner(&mut guard)?;
            let rules = guard.session.storage_ref()?.list_wfp_rules()?;
            (guard.geoip_engine.clone(), rules)
        };

        let snapshot = collect_live_traffic_snapshot(&mut geoip_clone, &persisted_rules);

        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        self.require_unlocked_inner(&mut guard)?;
        guard.geoip_engine = geoip_clone;
        guard.cached_broker_status = snapshot.broker_status;
        guard.cached_live_throughput_bps = snapshot
            .total_rx_bps
            .saturating_add(snapshot.total_tx_bps);
        guard.cached_active_socket_count = snapshot.active_socket_count;

        if snapshot.broker_status == BrokerConnectionStatus::Connected {
            if let Ok(storage) = guard.session.storage_ref() {
                let _ = storage.replace_wfp_rules(&snapshot.managed_rules);
            }
        }

        let updated_bootstrap = self.build_bootstrap_from_inner(&mut guard, None);
        Ok((snapshot, updated_bootstrap))
    }

    pub fn reconnect_broker(&self) -> IpcResult<(TrafficSnapshotResponse, BootstrapStateResponse)> {
        let persisted_rules = {
            let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
            self.require_unlocked_inner(&mut guard)?;
            guard.session.storage_ref()?.list_wfp_rules()?
        };

        if let BrokerCallOutcome::Connected(BrokerResponse::ManagedRules { rules }) =
            send_broker_request(&BrokerRequest::ListManagedWfpRules {})
        {
            for saved in &persisted_rules {
                let already_present = rules
                    .iter()
                    .any(|live| live.executable_path.eq_ignore_ascii_case(&saved.executable_path));
                if !already_present {
                    let _ = send_broker_request(&BrokerRequest::BlockAppByPath {
                        executable_path: saved.executable_path.clone(),
                    });
                }
            }
        }

        self.get_traffic_snapshot()
    }

    pub fn block_application<R: Runtime>(
        &self,
        executable_path: String,
        reauth: ReauthCredential,
        window: Option<&WebviewWindow<R>>,
    ) -> IpcResult<ManagedWfpRule> {
        self.verify_step_up_reauth(
            &reauth,
            window,
            "Authorize blocking network access for this application in AEGIS // LAN",
        )?;

        let validated_path = validate_blockable_executable_path(&executable_path)?;

        let resp = require_broker_response(&BrokerRequest::BlockAppByPath {
            executable_path: validated_path,
        })?;

        let BrokerResponse::RuleApplied { rule } = resp else {
            return Err(IpcError::internal_failure());
        };

        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        self.require_unlocked_inner(&mut guard)?;
        guard.cached_broker_status = BrokerConnectionStatus::Connected;

        let storage = guard.session.storage_ref()?;
        storage.upsert_wfp_rule(&rule)?;
        let _ = storage.append_audit_log(
            "FIREWALL",
            "WFP_APP_BLOCKED",
            &format!(
                "Created isolated AEGIS WFP block rule '{}' for '{}'.",
                rule.rule_id, rule.process_name
            ),
        );

        Ok(rule)
    }

    pub fn unblock_application<R: Runtime>(
        &self,
        rule_id: String,
        reauth: ReauthCredential,
        window: Option<&WebviewWindow<R>>,
    ) -> IpcResult<Vec<ManagedWfpRule>> {
        self.verify_step_up_reauth(
            &reauth,
            window,
            "Authorize removing this AEGIS // LAN firewall block rule",
        )?;

        let clean_id = validate_wfp_rule_id(&rule_id)?;
        let resp = require_broker_response(&BrokerRequest::UnblockAppByRuleId {
            rule_id: clean_id.clone(),
        })?;

        if !matches!(resp, BrokerResponse::RuleRemoved { .. }) {
            return Err(IpcError::internal_failure());
        }

        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        self.require_unlocked_inner(&mut guard)?;
        guard.cached_broker_status = BrokerConnectionStatus::Connected;

        let storage = guard.session.storage_ref()?;
        storage.delete_wfp_rule(&clean_id)?;
        let _ = storage.append_audit_log(
            "FIREWALL",
            "WFP_APP_UNBLOCKED",
            &format!("Removed AEGIS WFP block rule '{clean_id}'."),
        );

        storage.list_wfp_rules()
    }

    pub fn list_blocked_applications(&self) -> IpcResult<Vec<ManagedWfpRule>> {
        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        self.require_unlocked_inner(&mut guard)?;

        if let BrokerCallOutcome::Connected(BrokerResponse::ManagedRules { rules }) =
            send_broker_request(&BrokerRequest::ListManagedWfpRules {})
        {
            guard.cached_broker_status = BrokerConnectionStatus::Connected;
            if let Ok(storage) = guard.session.storage_ref() {
                let _ = storage.replace_wfp_rules(&rules);
            }
            return Ok(rules);
        }

        guard.session.storage_ref()?.list_wfp_rules()
    }

    pub fn clear_all_aegis_firewall_rules<R: Runtime>(
        &self,
        reauth: ReauthCredential,
        window: Option<&WebviewWindow<R>>,
    ) -> IpcResult<ClearFirewallRulesResponse> {
        self.verify_step_up_reauth(
            &reauth,
            window,
            "Confirm clearing all AEGIS // LAN application firewall rules",
        )?;

        let resp = require_broker_response(&BrokerRequest::RemoveAllManagedRules {})?;
        let BrokerResponse::AllRulesRemoved { removed_count } = resp else {
            return Err(IpcError::internal_failure());
        };

        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        self.require_unlocked_inner(&mut guard)?;
        guard.cached_broker_status = BrokerConnectionStatus::Connected;

        let storage = guard.session.storage_ref()?;
        storage.clear_wfp_rules()?;
        let _ = storage.append_audit_log(
            "FIREWALL",
            "WFP_ALL_RULES_CLEARED",
            &format!("Removed all AEGIS-owned WFP firewall rules ({removed_count} rules cleared)."),
        );

        Ok(ClearFirewallRulesResponse {
            removed_count,
            remaining_rules: Vec::new(),
        })
    }

    pub fn get_radar_snapshot(&self) -> IpcResult<RadarSnapshotResponse> {
        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        self.require_unlocked_inner(&mut guard)?;
        self.refresh_trust_on_inner(&mut guard)?;
        self.evaluate_arp_consistency_on_inner(&mut guard);

        let posture = guard.active_posture;
        let net_id = guard
            .cached_network
            .as_ref()
            .and_then(|n| n.matched_trusted_network_id.clone());

        let storage = guard.session.storage_ref()?;
        let alerts = storage.list_radar_alerts(30)?;

        if posture != TrustPosture::TrustedHome {
            return Ok(RadarSnapshotResponse {
                trust_posture: posture,
                network_id: None,
                evaluated_at_utc: None,
                exposure_score: None,
                arp_status: ArpConsistencyStatus::StandbySandbox,
                active_arp_anomalies: Vec::new(),
                alerts,
                deductions: Vec::new(),
                upnp_mappings: Vec::new(),
                router_advisories: generate_router_hygiene_advisories(&[], &[], None),
            });
        }

        let Some(active_net_id) = net_id else {
            return Err(IpcError::sandbox_restricted());
        };

        let saved_eval = storage.load_radar_evaluation(&active_net_id)?;
        let devices = storage.list_devices_for_network(&active_net_id)?;
        let gateway_device = devices.iter().find(|d| d.is_gateway);
        let gateway_model = gateway_device.and_then(|d| {
            d.nickname
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    d.upnp_model
                        .as_deref()
                        .filter(|m| !is_generic_placeholder_name(m))
                })
        });
        let gateway_open_ports: Vec<u16> = gateway_device
            .map(|d| d.open_ports.iter().map(|p| p.port).collect())
            .unwrap_or_default();

        if let Some(eval) = saved_eval {
            guard.cached_security_score = Some(eval.exposure_score);
            let has_legacy_sdk_text = eval
                .advisories
                .iter()
                .any(|adv| is_raw_ssdp_server_or_sdk_string(&adv.recommendation));
            let router_advisories = if has_legacy_sdk_text {
                generate_router_hygiene_advisories(
                    &gateway_open_ports,
                    &eval.upnp_mappings,
                    gateway_model,
                )
            } else {
                eval.advisories
            };

            Ok(RadarSnapshotResponse {
                trust_posture: posture,
                network_id: Some(active_net_id),
                evaluated_at_utc: Some(eval.evaluated_at_utc),
                exposure_score: Some(eval.exposure_score),
                arp_status: guard.cached_arp_status,
                active_arp_anomalies: guard.cached_arp_anomalies.clone(),
                alerts,
                deductions: eval.deductions,
                upnp_mappings: eval.upnp_mappings,
                router_advisories,
            })
        } else {
            Ok(RadarSnapshotResponse {
                trust_posture: posture,
                network_id: Some(active_net_id),
                evaluated_at_utc: None,
                exposure_score: guard.cached_security_score,
                arp_status: guard.cached_arp_status,
                active_arp_anomalies: guard.cached_arp_anomalies.clone(),
                alerts,
                deductions: Vec::new(),
                upnp_mappings: Vec::new(),
                router_advisories: generate_router_hygiene_advisories(
                    &gateway_open_ports,
                    &[],
                    gateway_model,
                ),
            })
        }
    }

    pub fn prepare_security_audit(&self) -> IpcResult<SecurityAuditContext> {
        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        self.require_unlocked_inner(&mut guard)?;
        self.refresh_trust_on_inner(&mut guard)?;

        if guard.active_posture != TrustPosture::TrustedHome {
            return Err(IpcError::sandbox_restricted());
        }

        let Some(ref live_net) = guard.cached_network else {
            return Err(IpcError::sandbox_restricted());
        };
        if live_net.is_vpn_or_tunnel || !live_net.is_rfc1918 {
            return Err(IpcError::sandbox_restricted());
        }

        let Some(network_id) = live_net.matched_trusted_network_id.clone() else {
            return Err(IpcError::sandbox_restricted());
        };
        let Some(gw_ip_str) = live_net.gateway_ipv4.as_ref() else {
            return Err(IpcError::sandbox_restricted());
        };
        let gateway_ip = gw_ip_str
            .parse::<Ipv4Addr>()
            .map_err(|_| IpcError::sandbox_restricted())?;
        let Some(gateway_mac) = live_net.gateway_mac.clone() else {
            return Err(IpcError::sandbox_restricted());
        };

        let interface_guid = live_net.interface_guid.clone();
        let Some((host_ip, prefix_len, _)) = read_local_adapter_identity(&interface_guid) else {
            return Err(IpcError::sandbox_restricted());
        };

        if self
            .audit_in_flight
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(IpcError::from_code(IpcErrorCode::RateLimited));
        }

        let devices = match guard.session.storage_ref() {
            Ok(storage) => storage.list_devices_for_network(&network_id).unwrap_or_default(),
            Err(err) => {
                self.audit_in_flight.store(false, Ordering::SeqCst);
                return Err(err);
            }
        };

        Ok(SecurityAuditContext {
            network_id,
            interface_guid,
            host_ip,
            prefix_len,
            gateway_ip,
            gateway_mac,
            devices,
            cancel_flag: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn execute_and_persist_security_audit(
        &self,
        ctx: SecurityAuditContext,
    ) -> IpcResult<(
        RadarSnapshotResponse,
        DeviceInventoryResponse,
        BootstrapStateResponse,
    )> {
        let (upnp_mappings, discovered_gw_model) =
            audit_gateway_upnp_port_mappings(ctx.host_ip, ctx.gateway_ip, &ctx.cancel_flag);
        let open_ports_map =
            audit_lan_open_ports(ctx.host_ip, ctx.prefix_len, &ctx.devices, &ctx.cancel_flag);

        self.audit_in_flight.store(false, Ordering::SeqCst);

        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        self.require_unlocked_inner(&mut guard)?;
        self.refresh_trust_on_inner(&mut guard)?;

        if guard.active_posture != TrustPosture::TrustedHome {
            return Err(IpcError::sandbox_restricted());
        }

        let active_net_id = guard
            .cached_network
            .as_ref()
            .and_then(|n| n.matched_trusted_network_id.clone());
        if active_net_id.as_deref() != Some(ctx.network_id.as_str()) {
            return Err(IpcError::sandbox_restricted());
        }

        self.evaluate_arp_consistency_on_inner(&mut guard);
        let arp_anomalies = guard.cached_arp_anomalies.clone();
        let arp_status = guard.cached_arp_status;

        let updated_devices = {
            let storage = guard.session.storage_ref()?;
            if let Some(ref clean_gw_model) = discovered_gw_model {
                let gw_dev_id = format!(
                    "{}::{}",
                    ctx.network_id,
                    ctx.gateway_mac.trim().to_ascii_uppercase()
                );
                let _ = storage.update_device_upnp_model_if_clean(&gw_dev_id, clean_gw_model);
            }
            storage.update_device_open_ports_map(&ctx.network_id, &open_ports_map)?
        };

        let mut host_inputs: Vec<HostOpenPortsInput> = Vec::with_capacity(updated_devices.len());
        let mut gw_open_ports: Vec<u16> = Vec::new();
        let mut gw_model: Option<String> = None;

        for dev in &updated_devices {
            if !dev.is_online {
                continue;
            }
            let ports: Vec<u16> = dev.open_ports.iter().map(|p| p.port).collect();
            if dev.is_gateway {
                gw_open_ports = ports.clone();
                gw_model = dev
                    .nickname
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| {
                        dev.upnp_model
                            .clone()
                            .filter(|m| !is_generic_placeholder_name(m))
                    });
            }
            host_inputs.push(HostOpenPortsInput {
                display_name: dev.display_name.clone(),
                ipv4_address: dev.ipv4_address.clone(),
                is_gateway: dev.is_gateway,
                open_ports: ports,
            });
        }

        let score_eval = compute_exposure_score(&arp_anomalies, &upnp_mappings, &host_inputs);
        let advisories = generate_router_hygiene_advisories(
            &gw_open_ports,
            &upnp_mappings,
            gw_model.as_deref(),
        );
        let evaluated_at_utc = Utc::now().to_rfc3339();

        let persisted = PersistedRadarEvaluation {
            network_id: ctx.network_id.clone(),
            evaluated_at_utc: evaluated_at_utc.clone(),
            exposure_score: score_eval.score,
            deductions: score_eval.deductions.clone(),
            upnp_mappings: upnp_mappings.clone(),
            advisories: advisories.clone(),
        };

        let alerts = {
            let storage = guard.session.storage_ref()?;
            storage.save_radar_evaluation(&persisted)?;
            let _ = storage.append_audit_log(
                "RADAR",
                "SECURITY_AUDIT_COMPLETED",
                &format!(
                    "Completed Defense Radar audit: exposure score {}/100 ({} UPnP forwards, {} deductions).",
                    score_eval.score,
                    upnp_mappings.len(),
                    score_eval.deductions.len()
                ),
            );
            storage.list_radar_alerts(30)?
        };

        guard.cached_security_score = Some(score_eval.score);
        let _ = Self::capture_snapshot_on_inner(&mut guard, "DEFENSE_RADAR_AUDIT");
        guard.last_periodic_snapshot_instant = Some(Instant::now());

        let upnp_events: Vec<RuleTriggerEvent> = upnp_mappings
            .iter()
            .filter(|m| m.enabled)
            .take(1)
            .map(|m| RuleTriggerEvent::UpnpPortOpened {
                external_port: m.external_port,
                protocol: m.protocol.clone(),
                internal_client: m.internal_client.clone(),
            })
            .collect();
        if !upnp_events.is_empty() {
            self.evaluate_rule_events_on_inner(&mut guard, &upnp_events);
        }

        let radar_resp = RadarSnapshotResponse {
            trust_posture: guard.active_posture,
            network_id: Some(ctx.network_id.clone()),
            evaluated_at_utc: Some(evaluated_at_utc),
            exposure_score: Some(score_eval.score),
            arp_status,
            active_arp_anomalies: arp_anomalies,
            alerts,
            deductions: score_eval.deductions,
            upnp_mappings,
            router_advisories: advisories,
        };

        let inventory_resp = DeviceInventoryResponse {
            network_id: Some(ctx.network_id),
            trust_posture: guard.active_posture,
            is_scanning: self.scan_control.is_scanning(),
            devices: updated_devices,
        };

        let bootstrap_resp = self.build_bootstrap_from_inner(&mut guard, None);

        Ok((radar_resp, inventory_resp, bootstrap_resp))
    }

    pub fn list_time_machine_snapshots(&self) -> IpcResult<Vec<TimeMachineSnapshotSummary>> {
        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        self.require_unlocked_inner(&mut guard)?;
        self.refresh_trust_on_inner(&mut guard)?;

        let matched_net_id = guard
            .cached_network
            .as_ref()
            .and_then(|n| n.matched_trusted_network_id.clone());
        let storage = guard.session.storage_ref()?;
        storage.list_time_machine_snapshots(matched_net_id.as_deref(), 120)
    }

    pub fn get_time_machine_snapshot(
        &self,
        snapshot_id: i64,
    ) -> IpcResult<TimeMachineSnapshotDetail> {
        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        self.require_unlocked_inner(&mut guard)?;
        let storage = guard.session.storage_ref()?;
        storage
            .get_time_machine_snapshot(snapshot_id)?
            .ok_or_else(IpcError::invalid_input)
    }

    pub fn capture_time_machine_snapshot(
        &self,
        reason: Option<String>,
    ) -> IpcResult<TimeMachineSnapshotSummary> {
        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        self.require_unlocked_inner(&mut guard)?;
        self.refresh_trust_on_inner(&mut guard)?;

        let clean_reason = reason
            .as_deref()
            .and_then(sanitize_lan_text)
            .unwrap_or_else(|| "MANUAL_CAPTURE".to_owned());

        let summary = Self::capture_snapshot_on_inner(&mut guard, &clean_reason)?;
        guard.last_periodic_snapshot_instant = Some(Instant::now());
        if let Ok(storage) = guard.session.storage_ref() {
            let _ = storage.append_audit_log(
                "TIME_MACHINE",
                "SNAPSHOT_CAPTURED",
                &format!(
                    "Captured encrypted Time Machine snapshot #{} ({} online / {} total devices).",
                    summary.id, summary.online_count, summary.total_count
                ),
            );
        }
        Ok(summary)
    }

    pub fn prune_expired_history(&self) -> IpcResult<PruneExpiredHistoryResponse> {
        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        self.require_unlocked_inner(&mut guard)?;
        let storage = guard.session.storage_ref()?;
        storage.prune_expired_records()
    }

    fn apply_isp_probe_to_inner(
        &self,
        inner: &mut CoordinatedSecurityInner,
        gateway_ip: Option<Ipv4Addr>,
        gw_rtt: Option<u32>,
        cf_rtt: Option<u32>,
        q9_rtt: Option<u32>,
    ) {
        let now_utc = Utc::now().to_rfc3339();
        let now_epoch = u64::try_from(Utc::now().timestamp().max(0)).unwrap_or(0);
        let update = inner.isp_monitor.record_probe_sample(
            gateway_ip,
            gw_rtt,
            cf_rtt,
            q9_rtt,
            now_utc,
            now_epoch,
        );
        inner.last_isp_probe_instant = Some(Instant::now());

        if let Ok(storage) = inner.session.storage_ref() {
            if let Some((started_at, loss, scope, summary)) = update.started_new {
                if let Ok(id) =
                    storage.insert_isp_incident(&started_at, None, 10, loss, &scope, &summary)
                {
                    inner.isp_monitor.bind_active_incident_id(id);
                }
                let _ = storage.append_audit_log("ISP_MONITOR", "OUTAGE_STARTED", &summary);
            }
            if let Some((id, dur, loss, summary)) = update.updated_ongoing {
                let _ = storage.update_isp_incident(id, None, dur, loss, &summary);
            }
            if let Some((id, ended_at, dur, loss, summary)) = update.closed_existing {
                let _ = storage.update_isp_incident(id, Some(&ended_at), dur, loss, &summary);
                let _ = storage.append_audit_log(
                    "ISP_MONITOR",
                    "OUTAGE_RESOLVED",
                    &format!("Resolved ISP/gateway incident #{id} (duration {dur}s)."),
                );
            }
            if let Some((ended_at, fallback_dur)) = update.close_all_ongoing_at_utc {
                let _ = storage.close_all_ongoing_isp_incidents(&ended_at, fallback_dur);
            }
        }

        if update.measured_loss_percent > 0 {
            let evt = RuleTriggerEvent::IspPacketLossMeasured {
                loss_percent: update.measured_loss_percent,
                fault_scope: update.fault_scope,
            };
            self.evaluate_rule_events_on_inner(inner, &[evt]);
        }
    }

    pub fn start_isp_monitor(&self) -> IpcResult<IspMonitorStatusSnapshot> {
        let gateway_ip = {
            let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
            self.require_unlocked_inner(&mut guard)?;
            self.refresh_trust_on_inner(&mut guard)?;
            if guard.active_posture != TrustPosture::TrustedHome {
                return Err(IpcError::sandbox_restricted());
            }
            let gw_str = guard
                .cached_network
                .as_ref()
                .and_then(|n| n.gateway_ipv4.clone());
            guard.isp_monitor.start(gw_str.clone());
            if let Ok(storage) = guard.session.storage_ref() {
                let _ = storage.append_audit_log(
                    "ISP_MONITOR",
                    "MONITOR_STARTED",
                    "Started user-controlled ISP Health & Line Quality monitor.",
                );
            }
            gw_str.and_then(|s| s.parse::<Ipv4Addr>().ok())
        };

        let (gw_rtt, cf_rtt, q9_rtt) = execute_isp_icmp_probes(gateway_ip);

        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        self.require_unlocked_inner(&mut guard)?;
        self.apply_isp_probe_to_inner(&mut guard, gateway_ip, gw_rtt, cf_rtt, q9_rtt);
        Ok(guard.isp_monitor.snapshot())
    }

    pub fn stop_isp_monitor(&self) -> IpcResult<IspMonitorStatusSnapshot> {
        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        self.require_unlocked_inner(&mut guard)?;
        guard.isp_monitor.stop_and_pause();
        if let Ok(storage) = guard.session.storage_ref() {
            let _ = storage.append_audit_log(
                "ISP_MONITOR",
                "MONITOR_STOPPED",
                "Paused ISP Health monitor (returned to zero external probe mode).",
            );
        }
        Ok(guard.isp_monitor.snapshot())
    }

    pub fn get_isp_status(&self) -> IpcResult<IspMonitorStatusSnapshot> {
        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        self.require_unlocked_inner(&mut guard)?;
        Ok(guard.isp_monitor.snapshot())
    }

    pub fn list_isp_incidents(&self) -> IpcResult<Vec<IspOutageIncidentRecord>> {
        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        self.require_unlocked_inner(&mut guard)?;
        let storage = guard.session.storage_ref()?;
        storage.list_isp_incidents(50)
    }

    fn write_export_file_to_app_data(
        base_dir: Option<&std::path::Path>,
        filename: &str,
        bytes: &[u8],
    ) -> IpcResult<String> {
        let root_dir = base_dir.ok_or_else(IpcError::storage_failure)?;
        let exports_dir = root_dir.join("exports");
        std::fs::create_dir_all(&exports_dir).map_err(|_| IpcError::storage_failure())?;
        restrict_path_to_current_user(&exports_dir).map_err(|_| IpcError::storage_failure())?;
        let full_path = exports_dir.join(filename);
        std::fs::write(&full_path, bytes).map_err(|_| IpcError::storage_failure())?;
        restrict_path_to_current_user(&full_path).map_err(|_| IpcError::storage_failure())?;
        Ok(UNEXPANDED_EXPORTS_HINT.to_owned())
    }

    pub fn export_isp_report(
        &self,
        format: ExportFormat,
        mask_sensitive_data: bool,
    ) -> IpcResult<ExportFileResponse> {
        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        self.require_unlocked_inner(&mut guard)?;
        self.refresh_trust_on_inner(&mut guard)?;

        let status = guard.isp_monitor.snapshot();
        let gateway_ip = guard
            .cached_network
            .as_ref()
            .and_then(|n| n.gateway_ipv4.clone());
        let network_name = guard
            .cached_network
            .as_ref()
            .map(|n| n.network_profile_name.clone());
        let base_dir = guard.vault.base_dir().map(std::path::Path::to_path_buf);

        let incidents = {
            let storage = guard.session.storage_ref()?;
            storage.list_isp_incidents(100)?
        };

        let now = Utc::now();
        let stamp = now.format("%Y%m%d_%H%M%S").to_string();
        let exported_at_utc = now.to_rfc3339();

        let (filename, payload_bytes) = match format {
            ExportFormat::Csv => {
                let csv = generate_isp_incidents_csv(&status, &incidents, mask_sensitive_data);
                (format!("aegis_isp_report_{stamp}.csv"), csv.into_bytes())
            }
            ExportFormat::Pdf => {
                let pdf = generate_isp_accountability_pdf(
                    &status,
                    &incidents,
                    gateway_ip.as_deref(),
                    network_name.as_deref(),
                    mask_sensitive_data,
                    &exported_at_utc,
                );
                (format!("aegis_isp_report_{stamp}.pdf"), pdf)
            }
        };

        let directory_hint =
            Self::write_export_file_to_app_data(base_dir.as_deref(), &filename, &payload_bytes)?;
        let byte_length = u32::try_from(payload_bytes.len()).unwrap_or(0);
        let record_count = incidents.len() as u32;

        if let Ok(storage) = guard.session.storage_ref() {
            let _ = storage.append_audit_log(
                "EXPORT",
                "ISP_REPORT_EXPORTED",
                &format!(
                    "Exported ISP Accountability report '{}' ({} bytes, privacy_masked={}).",
                    filename, byte_length, mask_sensitive_data
                ),
            );
        }

        Ok(ExportFileResponse {
            filename,
            directory_hint,
            format,
            masked: mask_sensitive_data,
            record_count,
            byte_length,
            exported_at_utc,
        })
    }

    pub fn export_devices_csv(&self, mask_sensitive_data: bool) -> IpcResult<ExportFileResponse> {
        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        self.require_unlocked_inner(&mut guard)?;
        self.refresh_trust_on_inner(&mut guard)?;

        let matched_net_id = guard
            .cached_network
            .as_ref()
            .and_then(|n| n.matched_trusted_network_id.clone());
        let base_dir = guard.vault.base_dir().map(std::path::Path::to_path_buf);

        let devices = match matched_net_id.as_deref() {
            Some(net_id) => {
                let storage = guard.session.storage_ref()?;
                storage.list_devices_for_network(net_id)?
            }
            None => Vec::new(),
        };

        let now = Utc::now();
        let stamp = now.format("%Y%m%d_%H%M%S").to_string();
        let exported_at_utc = now.to_rfc3339();
        let filename = format!("aegis_devices_{stamp}.csv");
        let csv_bytes = generate_devices_csv(&devices, mask_sensitive_data).into_bytes();
        let directory_hint =
            Self::write_export_file_to_app_data(base_dir.as_deref(), &filename, &csv_bytes)?;
        let byte_length = u32::try_from(csv_bytes.len()).unwrap_or(0);
        let record_count = devices.len() as u32;

        if let Ok(storage) = guard.session.storage_ref() {
            let _ = storage.append_audit_log(
                "EXPORT",
                "DEVICES_CSV_EXPORTED",
                &format!(
                    "Exported device inventory CSV '{}' ({} devices, privacy_masked={}).",
                    filename, record_count, mask_sensitive_data
                ),
            );
        }

        Ok(ExportFileResponse {
            filename,
            directory_hint,
            format: ExportFormat::Csv,
            masked: mask_sensitive_data,
            record_count,
            byte_length,
            exported_at_utc,
        })
    }

    pub fn send_wake_on_lan(
        &self,
        mac_address: String,
        device_label: Option<String>,
    ) -> IpcResult<SendWakeOnLanResponse> {
        let interface_guid = {
            let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
            self.require_unlocked_inner(&mut guard)?;
            self.refresh_trust_on_inner(&mut guard)?;

            if guard.active_posture != TrustPosture::TrustedHome {
                return Err(IpcError::sandbox_restricted());
            }
            let Some(ref live_net) = guard.cached_network else {
                return Err(IpcError::sandbox_restricted());
            };
            if live_net.is_vpn_or_tunnel || !live_net.is_rfc1918 {
                return Err(IpcError::sandbox_restricted());
            }
            live_net.interface_guid.clone()
        };

        let Some((host_ip, prefix_len, _)) = read_local_adapter_identity(&interface_guid) else {
            return Err(IpcError::sandbox_restricted());
        };

        let resp = execute_wake_on_lan(host_ip, prefix_len, &mac_address)?;

        if let Ok(guard) = self.inner.lock() {
            if let Ok(storage) = guard.session.storage_ref() {
                let target_desc = device_label
                    .as_deref()
                    .and_then(sanitize_lan_text)
                    .unwrap_or_else(|| resp.mac_address.clone());
                let _ = storage.append_audit_log(
                    "TOOLS",
                    "WAKE_ON_LAN_SENT",
                    &format!(
                        "Sent 102-byte Wake-on-LAN Magic Packet to '{}' ({}) via {}.",
                        target_desc, resp.mac_address, resp.directed_broadcast_ipv4
                    ),
                );
            }
        }

        Ok(resp)
    }

    pub fn run_traceroute(&self, target_ipv4: String) -> IpcResult<TracerouteResponse> {
        let (validated_ip, geoip_clone) = {
            let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
            self.require_unlocked_inner(&mut guard)?;
            self.refresh_trust_on_inner(&mut guard)?;

            let ip = validate_traceroute_target_ipv4(&target_ipv4, guard.active_posture)?;
            (ip, guard.geoip_engine.clone())
        };

        if self
            .traceroute_in_flight
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(IpcError::from_code(IpcErrorCode::RateLimited));
        }

        self.traceroute_cancel_flag.store(false, Ordering::SeqCst);
        let cancel_ref = Arc::clone(&self.traceroute_cancel_flag);
        let result = execute_visual_traceroute(validated_ip, &geoip_clone, &cancel_ref);
        self.traceroute_in_flight.store(false, Ordering::SeqCst);

        if let Ok(guard) = self.inner.lock() {
            if let Ok(storage) = guard.session.storage_ref() {
                let _ = storage.append_audit_log(
                    "TOOLS",
                    "TRACEROUTE_COMPLETED",
                    &format!(
                        "Completed visual traceroute to {} ({} hops, reached_target={}).",
                        result.target_ipv4,
                        result.hops.len(),
                        result.reached_target
                    ),
                );
            }
        }

        Ok(result)
    }

    pub fn cancel_traceroute(&self) -> IpcResult<()> {
        {
            let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
            self.require_unlocked_inner(&mut guard)?;
        }
        self.traceroute_cancel_flag.store(true, Ordering::SeqCst);
        Ok(())
    }

    pub fn run_dns_benchmark(&self) -> IpcResult<DnsBenchmarkResponse> {
        let (local_ip, gateway_ip) = {
            let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
            self.require_unlocked_inner(&mut guard)?;
            self.refresh_trust_on_inner(&mut guard)?;

            if guard.active_posture != TrustPosture::TrustedHome {
                return Err(IpcError::sandbox_restricted());
            }

            let loc_ip = guard
                .cached_network
                .as_ref()
                .and_then(|n| n.ipv4_address.as_ref())
                .and_then(|s| s.parse::<Ipv4Addr>().ok());
            let gw_ip = guard
                .cached_network
                .as_ref()
                .and_then(|n| n.gateway_ipv4.as_ref())
                .and_then(|s| s.parse::<Ipv4Addr>().ok());
            (loc_ip, gw_ip)
        };

        let result = execute_dns_benchmark(local_ip, gateway_ip);

        if let Ok(guard) = self.inner.lock() {
            if let Ok(storage) = guard.session.storage_ref() {
                let winner = result
                    .recommended_resolver
                    .as_deref()
                    .unwrap_or("No reachable resolver");
                let _ = storage.append_audit_log(
                    "TOOLS",
                    "DNS_BENCHMARK_COMPLETED",
                    &format!("Completed DNS resolution benchmark. Fastest resolver: {winner}."),
                );
            }
        }

        Ok(result)
    }

    pub fn list_automation_rules(&self) -> IpcResult<AutomationRulesOverviewResponse> {
        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        self.require_unlocked_inner(&mut guard)?;
        let sandbox_locked_by_rule = guard.sandbox_locked_by_rule;
        let storage = guard.session.storage_ref()?;
        let rules = storage.list_automation_rules()?;
        let recent_firings = storage.list_rule_firings(30)?;
        Ok(AutomationRulesOverviewResponse {
            rules,
            recent_firings,
            sandbox_locked_by_rule,
        })
    }

    pub fn upsert_automation_rule(
        &self,
        req: UpsertAutomationRuleRequest,
    ) -> IpcResult<AutomationRulesOverviewResponse> {
        let (clean_name, clean_threshold, clean_cooldown) = validate_automation_rule_input(
            &req.name,
            req.trigger_kind,
            req.threshold_percent,
            req.cooldown_seconds,
        )?;

        let rule_id = match req.id {
            Some(ref existing_id) if !existing_id.trim().is_empty() => {
                validate_safe_identifier(existing_id.trim(), 64)?;
                existing_id.trim().to_owned()
            }
            _ => format!("rule_{}", Uuid::new_v4().simple()),
        };

        {
            let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
            self.require_unlocked_inner(&mut guard)?;
            let record = AutomationRuleRecord {
                id: rule_id.clone(),
                name: clean_name.clone(),
                trigger_kind: req.trigger_kind,
                threshold_percent: clean_threshold,
                allowed_action: req.allowed_action,
                cooldown_seconds: clean_cooldown,
                enabled: req.enabled,
                last_fired_at_utc: None,
                fire_count: 0,
            };
            let storage = guard.session.storage_ref()?;
            storage.upsert_automation_rule(&record)?;
            let _ = storage.append_audit_log(
                "RULES",
                "RULE_UPSERTED",
                &format!(
                    "Saved automation rule '{}' ({} -> {}, cooldown {}s).",
                    clean_name,
                    req.trigger_kind.as_db_str(),
                    req.allowed_action.as_db_str(),
                    clean_cooldown
                ),
            );
        }

        self.list_automation_rules()
    }

    pub fn toggle_automation_rule(
        &self,
        rule_id: String,
        enabled: bool,
    ) -> IpcResult<AutomationRulesOverviewResponse> {
        validate_safe_identifier(&rule_id, 64)?;
        {
            let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
            self.require_unlocked_inner(&mut guard)?;
            let storage = guard.session.storage_ref()?;
            storage.toggle_automation_rule(&rule_id, enabled)?;
        }
        self.list_automation_rules()
    }

    pub fn delete_automation_rule(
        &self,
        rule_id: String,
    ) -> IpcResult<AutomationRulesOverviewResponse> {
        validate_safe_identifier(&rule_id, 64)?;
        {
            let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
            self.require_unlocked_inner(&mut guard)?;
            let storage = guard.session.storage_ref()?;
            storage.delete_automation_rule(&rule_id)?;
            let _ = storage.append_audit_log(
                "RULES",
                "RULE_DELETED",
                &format!("Deleted automation rule '{rule_id}'."),
            );
        }
        self.list_automation_rules()
    }

    pub fn test_automation_rule(&self, rule_id: String) -> IpcResult<RuleDryRunPreview> {
        validate_safe_identifier(&rule_id, 64)?;
        let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
        self.require_unlocked_inner(&mut guard)?;

        let matched_net_id = guard
            .cached_network
            .as_ref()
            .and_then(|n| n.matched_trusted_network_id.clone());
        let gateway_anomaly_active = guard
            .cached_arp_anomalies
            .iter()
            .any(|a| a.kind == ArpAnomalyKind::GatewayMacChanged);
        let current_loss = guard.isp_monitor.snapshot().rolling_packet_loss_percent;

        let (all_rules, rule, new_dev_count, upnp_count) = {
            let storage = guard.session.storage_ref()?;
            let rules = storage.list_automation_rules()?;
            let found = rules
                .iter()
                .find(|r| r.id == rule_id)
                .cloned()
                .ok_or_else(IpcError::invalid_input)?;

            let (devs, upnp) = match matched_net_id.as_deref() {
                Some(net_id) => {
                    let list = storage.list_devices_for_network(net_id).unwrap_or_default();
                    let new_cnt = list.iter().filter(|d| d.is_newly_discovered).count();
                    let eval = storage.load_radar_evaluation(net_id).ok().flatten();
                    let upnp_cnt = eval
                        .map(|e| e.upnp_mappings.iter().filter(|m| m.enabled).count())
                        .unwrap_or(0);
                    (new_cnt, upnp_cnt)
                }
                None => (0, 0),
            };
            (rules, found, devs, upnp)
        };
        guard.rule_engine.hydrate_from_persisted_rules(&all_rules);

        let now_epoch = u64::try_from(Utc::now().timestamp().max(0)).unwrap_or(0);
        Ok(guard.rule_engine.preview_dry_run(
            &rule,
            new_dev_count,
            gateway_anomaly_active,
            upnp_count,
            current_loss,
            now_epoch,
        ))
    }

    pub fn acknowledge_alert(&self, alert_id: i64) -> IpcResult<RadarSnapshotResponse> {
        {
            let mut guard = self.inner.lock().map_err(|_| IpcError::internal_failure())?;
            self.require_unlocked_inner(&mut guard)?;
            let storage = guard.session.storage_ref()?;
            storage.acknowledge_radar_alert(alert_id)?;
            let _ = storage.append_audit_log(
                "RADAR",
                "ALERT_ACKNOWLEDGED",
                &format!("Acknowledged Defense Radar alert #{alert_id}."),
            );
        }
        self.get_radar_snapshot()
    }

    pub fn poll_background_transitions(&self) -> Option<BootstrapStateResponse> {
        let (should_probe_isp, gateway_ip) = {
            let Ok(mut guard) = self.inner.lock() else {
                return None;
            };

            if guard.session.enforce_idle_timeout() {
                self.scan_control.cancel_active_scan();
                self.traceroute_cancel_flag.store(true, Ordering::SeqCst);
                Self::reset_unlocked_telemetry_caches(&mut guard);
                return Some(self.build_bootstrap_from_inner(&mut guard, None));
            }

            if !guard.session.is_unlocked() {
                return None;
            }

            let isp_due = guard.active_posture == TrustPosture::TrustedHome
                && guard.isp_monitor.is_running()
                && guard
                    .last_isp_probe_instant
                    .map(|t| t.elapsed() >= Duration::from_secs(10))
                    .unwrap_or(true);
            let gw_ip = guard
                .cached_network
                .as_ref()
                .and_then(|n| n.gateway_ipv4.as_ref())
                .and_then(|s| s.parse::<Ipv4Addr>().ok());
            (isp_due, gw_ip)
        };

        let isp_probe_results = if should_probe_isp {
            Some(execute_isp_icmp_probes(gateway_ip))
        } else {
            None
        };

        let Ok(mut guard) = self.inner.lock() else {
            return None;
        };
        if !guard.session.is_unlocked() {
            return None;
        }

        if let Some((gw_rtt, cf_rtt, q9_rtt)) = isp_probe_results {
            if guard.isp_monitor.is_running() {
                self.apply_isp_probe_to_inner(&mut guard, gateway_ip, gw_rtt, cf_rtt, q9_rtt);
            }
        }

        let prev_posture = guard.active_posture;
        let prev_net = guard.cached_network.clone();
        let prev_broker = guard.cached_broker_status;
        let prev_arp = guard.cached_arp_status;

        let _ = self.refresh_trust_on_inner(&mut guard);
        Self::probe_broker_status_on_inner(&mut guard);
        self.evaluate_arp_consistency_on_inner(&mut guard);

        if guard.active_posture == TrustPosture::TrustedHome {
            let snapshot_due = guard
                .last_periodic_snapshot_instant
                .map(|t| t.elapsed() >= Duration::from_secs(60))
                .unwrap_or(true);
            if snapshot_due {
                let _ = Self::capture_snapshot_on_inner(&mut guard, "PERIODIC_HEARTBEAT");
                guard.last_periodic_snapshot_instant = Some(Instant::now());
            }
        }

        if guard.active_posture != prev_posture
            || guard.cached_network != prev_net
            || guard.cached_broker_status != prev_broker
            || guard.cached_arp_status != prev_arp
        {
            return Some(self.build_bootstrap_from_inner(&mut guard, None));
        }

        None
    }
}

pub fn is_allowed_webview_navigation(url: &Url) -> bool {
    let scheme = url.scheme();
    let host = url.host_str();

    if scheme == "tauri" && host == Some("localhost") {
        return true;
    }

    if (scheme == "http" || scheme == "https") && host == Some("tauri.localhost") {
        return true;
    }

    #[cfg(debug_assertions)]
    if scheme == "http"
        && (host == Some("localhost") || host == Some("127.0.0.1"))
        && url.port() == Some(1420)
    {
        return true;
    }

    false
}

pub fn build_navigation_lock_plugin<R: Runtime>() -> TauriPlugin<R> {
    PluginBuilder::new("aegis-navigation-lock")
        .on_navigation(|_webview, url| is_allowed_webview_navigation(url))
        .build()
}

#[cfg(test)]
mod tests {
    use super::{is_allowed_webview_navigation, RuntimeSecurityState, UNEXPANDED_EXPORTS_HINT};
    use aegis_core::{IpcErrorCode, ReauthCredential, SessionLockState, TrustPosture};
    use tauri::Url;

    #[test]
    fn locked_session_and_passive_sandbox_reject_active_discovery_audit_and_firewall_ipc() {
        let temp_dir =
            std::env::temp_dir().join(format!("aegis_state_test_{}", uuid::Uuid::new_v4()));
        let state = RuntimeSecurityState::with_isolated_dir(temp_dir.clone());
        let valid_reauth = ReauthCredential::Pin {
            pin: "847291".to_owned(),
        };
        let wrong_reauth = ReauthCredential::Pin {
            pin: "111111".to_owned(),
        };

        let initial = state.read_bootstrap_state(Some("boot_01"));
        assert!(initial.is_ok());
        if let Ok(resp) = initial {
            assert_eq!(resp.trust_posture, TrustPosture::PassiveSandbox);
            assert_eq!(resp.session_lock_state, SessionLockState::Locked);
            assert!(!resp.sandbox_locked_by_rule);
        }

        assert_eq!(
            state.read_security_overview().map_err(|e| e.code),
            Err(IpcErrorCode::SessionLocked)
        );
        assert_eq!(
            state.cancel_lan_scan().err().map(|e| e.code),
            Some(IpcErrorCode::SessionLocked)
        );
        assert_eq!(
            state.cancel_traceroute().err().map(|e| e.code),
            Some(IpcErrorCode::SessionLocked)
        );
        assert_eq!(
            state.prepare_trusted_home_scan().err().map(|e| e.code),
            Some(IpcErrorCode::SessionLocked)
        );
        assert_eq!(
            state.prepare_security_audit().err().map(|e| e.code),
            Some(IpcErrorCode::SessionLocked)
        );
        assert_eq!(
            state.get_traffic_snapshot().err().map(|e| e.code),
            Some(IpcErrorCode::SessionLocked)
        );
        assert_eq!(
            state.get_radar_snapshot().err().map(|e| e.code),
            Some(IpcErrorCode::SessionLocked)
        );
        assert_eq!(
            state
                .block_application::<tauri::Wry>(
                    r"C:\Program Files\App\app.exe".to_owned(),
                    valid_reauth.clone(),
                    None,
                )
                .err()
                .map(|e| e.code),
            Some(IpcErrorCode::SessionLocked)
        );
        assert_eq!(
            state
                .unblock_application::<tauri::Wry>(
                    "wfp_12345".to_owned(),
                    valid_reauth.clone(),
                    None,
                )
                .err()
                .map(|e| e.code),
            Some(IpcErrorCode::SessionLocked)
        );
        assert_eq!(
            state
                .clear_all_aegis_firewall_rules::<tauri::Wry>(valid_reauth.clone(), None)
                .err()
                .map(|e| e.code),
            Some(IpcErrorCode::SessionLocked)
        );
        assert_eq!(
            state
                .ping_device("net_1::AA:BB:CC:DD:EE:FF".to_owned())
                .map_err(|e| e.code),
            Err(IpcErrorCode::SessionLocked)
        );

        let init_res = state.initialize_vault_and_unlock("847291".to_owned(), Some(15));
        assert!(init_res.is_ok());
        if let Ok(unlocked_boot) = init_res {
            assert_eq!(
                unlocked_boot.session_lock_state,
                SessionLockState::UnlockedStandard
            );
            assert_eq!(unlocked_boot.trust_posture, TrustPosture::PassiveSandbox);
        }

        assert_eq!(
            state.prepare_trusted_home_scan().err().map(|e| e.code),
            Some(IpcErrorCode::SandboxRestricted)
        );
        assert_eq!(
            state.prepare_security_audit().err().map(|e| e.code),
            Some(IpcErrorCode::SandboxRestricted)
        );
        assert_eq!(
            state.start_isp_monitor().err().map(|e| e.code),
            Some(IpcErrorCode::SandboxRestricted)
        );
        assert_eq!(
            state.run_dns_benchmark().err().map(|e| e.code),
            Some(IpcErrorCode::SandboxRestricted)
        );
        assert_eq!(
            state
                .ping_device("net_1::AA:BB:CC:DD:EE:FF".to_owned())
                .map_err(|e| e.code),
            Err(IpcErrorCode::SandboxRestricted)
        );
        assert_eq!(
            state
                .send_wake_on_lan("F4:B3:01:12:34:56".to_owned(), None)
                .map_err(|e| e.code),
            Err(IpcErrorCode::SandboxRestricted)
        );
        assert_eq!(
            state
                .capture_time_machine_snapshot(None)
                .map_err(|e| e.code),
            Err(IpcErrorCode::SandboxRestricted)
        );

        assert_eq!(
            state
                .block_application::<tauri::Wry>(
                    r"C:\Program Files\App\app.exe".to_owned(),
                    wrong_reauth.clone(),
                    None,
                )
                .err()
                .map(|e| e.code),
            Some(IpcErrorCode::AuthFailed)
        );
        assert_eq!(
            state
                .revoke_trusted_network::<tauri::Wry>(
                    "net_home_01".to_owned(),
                    wrong_reauth.clone(),
                    None,
                )
                .err()
                .map(|e| e.code),
            Some(IpcErrorCode::AuthFailed)
        );

        if let Ok(mut guard) = state.inner.lock() {
            guard.sandbox_locked_by_rule = true;
        }
        if let Ok(ov) = state.read_security_overview() {
            assert!(ov.sandbox_locked_by_rule);
        }
        assert_eq!(
            state
                .clear_rule_sandbox_lock::<tauri::Wry>(valid_reauth.clone(), None)
                .err()
                .map(|e| e.code),
            Some(IpcErrorCode::SandboxRestricted)
        );
        if let Ok(ov_after) = state.read_security_overview() {
            assert!(ov_after.sandbox_locked_by_rule);
        }

        let rules_ov = state.list_automation_rules();
        assert!(rules_ov.is_ok());
        if let Ok(ov) = rules_ov {
            assert_eq!(ov.rules.len(), 4);
            assert!(ov.sandbox_locked_by_rule);
            let preview = state.test_automation_rule(ov.rules[0].id.clone());
            assert!(preview.is_ok());
        }

        let pdf_export = state.export_isp_report(aegis_core::ExportFormat::Pdf, true);
        assert!(pdf_export.is_ok());
        if let Ok(exp) = pdf_export {
            assert_eq!(exp.directory_hint, UNEXPANDED_EXPORTS_HINT);
        }
        let csv_export = state.export_devices_csv(true);
        assert!(csv_export.is_ok());
        if let Ok(exp) = csv_export {
            assert_eq!(exp.directory_hint, UNEXPANDED_EXPORTS_HINT);
        }

        assert_eq!(
            state
                .block_application::<tauri::Wry>(
                    r"C:\Windows\System32\svchost.exe".to_owned(),
                    valid_reauth.clone(),
                    None,
                )
                .err()
                .map(|e| e.code),
            Some(IpcErrorCode::UnauthorizedAction)
        );
        assert_eq!(
            state
                .block_application::<tauri::Wry>(
                    r"..\relative\app.exe".to_owned(),
                    valid_reauth,
                    None,
                )
                .err()
                .map(|e| e.code),
            Some(IpcErrorCode::InvalidInput)
        );

        let locked_boot = state.lock_session();
        assert!(locked_boot.is_ok());

        let _ = state.unlock_with_pin("000000".to_owned());
        let _ = state.unlock_with_pin("000000".to_owned());
        let third_fail = state.unlock_with_pin("000000".to_owned());
        assert_eq!(
            third_fail.err().map(|e| e.code),
            Some(IpcErrorCode::AuthLockedOut)
        );

        let restarted_state = RuntimeSecurityState::with_isolated_dir(temp_dir.clone());
        assert_eq!(
            restarted_state
                .unlock_with_pin("847291".to_owned())
                .err()
                .map(|e| e.code),
            Some(IpcErrorCode::AuthLockedOut)
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn navigation_lock_blocks_external_and_local_network_urls() {
        if let Ok(url) = Url::parse("http://tauri.localhost/index.html") {
            assert!(is_allowed_webview_navigation(&url));
        }
        if let Ok(url) = Url::parse("https://example.com") {
            assert!(!is_allowed_webview_navigation(&url));
        }
        if let Ok(url) = Url::parse("http://192.168.1.1") {
            assert!(!is_allowed_webview_navigation(&url));
        }
    }
}
