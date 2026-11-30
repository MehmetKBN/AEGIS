use crate::broker::ManagedWfpRule;
use crate::export::ExportFormat;
use crate::network::GeoIpResolution;
use crate::radar::{
    ArpAnomalyFinding, ArpConsistencyStatus, OpenPortFinding, PortRiskSeverity,
    RouterHygieneAdvisory, ScoreDeductionItem, UpnpPortMappingRecord,
};
use crate::rules::{AllowedRuleAction, AutomationRuleRecord, RuleFiringRecord, RuleTriggerKind};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const APP_DISPLAY_NAME: &str = "AEGIS // LAN";
pub const TARGET_ARCHITECTURE: &str = "x86_64-pc-windows-msvc";
pub const DEFAULT_RETENTION_DAYS: u32 = 14;
pub const DEFAULT_IDLE_TIMEOUT_MINUTES: u32 = 15;
pub const WIPE_LOCAL_DATA_TOKEN: &str = "WIPE-AEGIS-DATA";
pub const RESET_CORRUPTED_VAULT_TOKEN: &str = "RESET-CORRUPTED-VAULT";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TrustPosture {
    #[default]
    PassiveSandbox,
    TrustedHome,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BrokerConnectionStatus {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    AccessDenied,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SessionLockState {
    UnlockedStandard,
    #[default]
    Locked,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum VaultProvisioningState {
    #[default]
    Uninitialized,
    Ready,
    Corrupted,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WindowsHelloAvailability {
    Available,
    NotConfigured,
    DeviceNotPresent,
    DisabledByPolicy,
    #[default]
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionStatus {
    pub vault_state: VaultProvisioningState,
    pub lock_state: SessionLockState,
    pub windows_hello: WindowsHelloAvailability,
    pub pin_configured: bool,
    pub failed_pin_attempts: u32,
    pub lockout_remaining_seconds: u64,
    pub idle_timeout_minutes: u32,
}

impl Default for SessionStatus {
    fn default() -> Self {
        Self {
            vault_state: VaultProvisioningState::Uninitialized,
            lock_state: SessionLockState::Locked,
            windows_hello: WindowsHelloAvailability::Unavailable,
            pin_configured: false,
            failed_pin_attempts: 0,
            lockout_remaining_seconds: 0,
            idle_timeout_minutes: DEFAULT_IDLE_TIMEOUT_MINUTES,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WindowsNetworkCategory {
    Public,
    Private,
    DomainAuthenticated,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AdapterKind {
    Ethernet,
    WiFi,
    VpnTunnel,
    VirtualOrLoopback,
    #[default]
    Other,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TrustDenialReason {
    EnrolledTrustedHome,
    #[default]
    NotEnrolled,
    PublicNetworkCategory,
    UnknownNetworkCategory,
    VpnOrTunnelInterface,
    NonRfc1918Subnet,
    MissingGatewayMac,
    GatewayMacMismatch,
    BssidMismatch,
    NoActiveAdapter,
    SessionLocked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveNetworkSnapshot {
    pub interface_name: String,
    pub interface_description: String,
    pub interface_guid: String,
    pub network_profile_name: String,
    pub adapter_kind: AdapterKind,
    pub is_vpn_or_tunnel: bool,
    pub ipv4_address: Option<String>,
    pub subnet_prefix: Option<String>,
    pub is_rfc1918: bool,
    pub gateway_ipv4: Option<String>,
    pub gateway_mac: Option<String>,
    pub wifi_bssid: Option<String>,
    pub network_category: WindowsNetworkCategory,
    pub eligible_for_trust_enrollment: bool,
    pub status_reason: TrustDenialReason,
    pub matched_trusted_network_id: Option<String>,
    pub matched_trusted_network_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedNetworkRecord {
    pub id: String,
    pub nickname: String,
    pub interface_guid: String,
    pub subnet_prefix: String,
    pub gateway_ipv4: String,
    pub gateway_mac: String,
    pub wifi_bssid: Option<String>,
    pub network_profile_name: String,
    pub created_at_utc: String,
    pub last_matched_at_utc: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditLogEntry {
    pub id: i64,
    pub timestamp_utc: String,
    pub category: String,
    pub event_type: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettingsRecord {
    pub retention_days: u32,
    pub idle_timeout_minutes: u32,
}

impl Default for AppSettingsRecord {
    fn default() -> Self {
        Self {
            retention_days: DEFAULT_RETENTION_DAYS,
            idle_timeout_minutes: DEFAULT_IDLE_TIMEOUT_MINUTES,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DeviceCategory {
    Gateway,
    ThisHost,
    Workstation,
    Mobile,
    IoT,
    MediaConsole,
    Printer,
    #[default]
    Unknown,
}

impl DeviceCategory {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gateway => "gateway",
            Self::ThisHost => "thisHost",
            Self::Workstation => "workstation",
            Self::Mobile => "mobile",
            Self::IoT => "ioT",
            Self::MediaConsole => "mediaConsole",
            Self::Printer => "printer",
            Self::Unknown => "unknown",
        }
    }

    pub fn from_db_str(value: &str) -> Self {
        match value {
            "gateway" => Self::Gateway,
            "thisHost" => Self::ThisHost,
            "workstation" => Self::Workstation,
            "mobile" => Self::Mobile,
            "ioT" | "iot" => Self::IoT,
            "mediaConsole" => Self::MediaConsole,
            "printer" => Self::Printer,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredDeviceRecord {
    pub id: String,
    pub network_id: String,
    pub mac_address: String,
    pub ipv4_address: String,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub vendor_oui: Option<String>,
    pub auto_category: DeviceCategory,
    #[serde(default)]
    pub custom_category: Option<DeviceCategory>,
    pub effective_category: DeviceCategory,
    #[serde(default)]
    pub nickname: Option<String>,
    pub display_name: String,
    #[serde(default)]
    pub room_group: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub services: Vec<String>,
    #[serde(default)]
    pub upnp_model: Option<String>,
    #[serde(default)]
    pub open_ports: Vec<OpenPortFinding>,
    pub is_online: bool,
    pub is_gateway: bool,
    pub is_this_host: bool,
    #[serde(default)]
    pub is_newly_discovered: bool,
    #[serde(default)]
    pub latency_ms: Option<u32>,
    pub first_seen_utc: String,
    pub last_seen_utc: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ScanPhase {
    #[default]
    Idle,
    IcmpSweep,
    ProtocolEnrichment,
    Completed,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanProgressPayload {
    pub scan_id: String,
    pub phase: ScanPhase,
    pub probed_hosts: u32,
    pub total_hosts: u32,
    pub discovered_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SubsystemReadiness {
    Standby,
    NotInitialized,
    SandboxRestricted,
    Ready,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceReadiness {
    pub phase_zero_shell_ready: bool,
    pub storage_engine: SubsystemReadiness,
    pub discovery_engine: SubsystemReadiness,
    pub telemetry_engine: SubsystemReadiness,
    pub defense_radar: SubsystemReadiness,
    pub rules_engine: SubsystemReadiness,
}

impl WorkspaceReadiness {
    pub const fn locked_defaults() -> Self {
        Self {
            phase_zero_shell_ready: true,
            storage_engine: SubsystemReadiness::Standby,
            discovery_engine: SubsystemReadiness::SandboxRestricted,
            telemetry_engine: SubsystemReadiness::Standby,
            defense_radar: SubsystemReadiness::Standby,
            rules_engine: SubsystemReadiness::NotInitialized,
        }
    }

    pub const fn unlocked_with_posture(posture: TrustPosture) -> Self {
        let trusted_scope = match posture {
            TrustPosture::TrustedHome => SubsystemReadiness::Ready,
            TrustPosture::PassiveSandbox => SubsystemReadiness::SandboxRestricted,
        };
        Self {
            phase_zero_shell_ready: true,
            storage_engine: SubsystemReadiness::Ready,
            discovery_engine: trusted_scope,
            telemetry_engine: SubsystemReadiness::Ready,
            defense_radar: trusted_scope,
            rules_engine: SubsystemReadiness::Ready,
        }
    }
}

impl Default for WorkspaceReadiness {
    fn default() -> Self {
        Self::locked_defaults()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BootstrapStateRequest {
    pub client_request_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BootstrapStateResponse {
    pub app_name: String,
    pub app_version: String,
    pub target_arch: String,
    pub trust_posture: TrustPosture,
    pub session_lock_state: SessionLockState,
    pub session_status: SessionStatus,
    pub broker_status: BrokerConnectionStatus,
    pub security_score: Option<u8>,
    pub live_throughput_bps: u64,
    #[serde(default)]
    pub active_socket_count: u32,
    #[serde(default)]
    pub sandbox_locked_by_rule: bool,
    pub workspace_readiness: WorkspaceReadiness,
    pub live_network: Option<LiveNetworkSnapshot>,
    pub client_request_id: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InitializeVaultRequest {
    pub pin: String,
    pub idle_timeout_minutes: Option<u32>,
}

impl std::fmt::Debug for InitializeVaultRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InitializeVaultRequest")
            .field("pin", &"[REDACTED]")
            .field("idle_timeout_minutes", &self.idle_timeout_minutes)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnlockSessionWithPinRequest {
    pub pin: String,
}

impl std::fmt::Debug for UnlockSessionWithPinRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnlockSessionWithPinRequest")
            .field("pin", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnlockSessionWithWindowsHelloRequest {
    pub client_request_id: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LockSessionRequest {
    pub client_request_id: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordUserActivityRequest {
    pub client_request_id: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecurityOverviewRequest {
    pub client_request_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityOverviewResponse {
    pub trust_posture: TrustPosture,
    #[serde(default)]
    pub sandbox_locked_by_rule: bool,
    pub live_network: LiveNetworkSnapshot,
    pub trusted_networks: Vec<TrustedNetworkRecord>,
    pub settings: AppSettingsRecord,
    pub recent_audit_entries: Vec<AuditLogEntry>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(tag = "method", rename_all = "camelCase", deny_unknown_fields)]
pub enum ReauthCredential {
    WindowsHello,
    Pin { pin: String },
}

impl std::fmt::Debug for ReauthCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WindowsHello => f.write_str("ReauthCredential::WindowsHello"),
            Self::Pin { .. } => f
                .debug_struct("ReauthCredential::Pin")
                .field("pin", &"[REDACTED]")
                .finish(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustCurrentNetworkRequest {
    pub nickname: String,
    pub reauth: ReauthCredential,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RevokeTrustedNetworkRequest {
    pub network_id: String,
    pub reauth: ReauthCredential,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClearRuleSandboxLockRequest {
    pub reauth: ReauthCredential,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateAppSettingsRequest {
    pub retention_days: u32,
    pub idle_timeout_minutes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WipeLocalDataRequest {
    pub confirmation_token: String,
    pub reauth: ReauthCredential,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResetCorruptedVaultRequest {
    pub confirmation_token: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StartLanScanRequest {
    pub client_request_id: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CancelLanScanRequest {
    pub client_request_id: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListDevicesRequest {
    pub client_request_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceInventoryResponse {
    pub network_id: Option<String>,
    pub trust_posture: TrustPosture,
    pub is_scanning: bool,
    pub devices: Vec<DiscoveredDeviceRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateDeviceMetadataRequest {
    pub device_id: String,
    pub nickname: Option<String>,
    pub room_group: Option<String>,
    pub custom_category: Option<DeviceCategory>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PingDeviceRequest {
    pub device_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PingDeviceResponse {
    pub device_id: String,
    pub ipv4_address: String,
    pub reachable: bool,
    pub latency_ms: Option<u32>,
    pub checked_at_utc: String,
    pub updated_device: DiscoveredDeviceRecord,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum TransportProtocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessConnectionRecord {
    pub protocol: TransportProtocol,
    pub local_ipv4: String,
    pub local_port: u16,
    pub remote_ipv4: String,
    pub remote_port: u16,
    pub tcp_state: String,
    pub geo: GeoIpResolution,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppTrafficRow {
    pub row_key: String,
    pub pid: u32,
    pub process_name: String,
    pub executable_path: Option<String>,
    pub is_protected_system_app: bool,
    pub is_blocked_by_aegis: bool,
    pub blocked_rule_id: Option<String>,
    pub tcp_socket_count: u32,
    pub udp_socket_count: u32,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub connections: Vec<ProcessConnectionRecord>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrafficSnapshotRequest {
    pub client_request_id: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReconnectBrokerRequest {
    pub client_request_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficSnapshotResponse {
    pub captured_at_utc: String,
    pub broker_status: BrokerConnectionStatus,
    pub etw_active: bool,
    pub geoip_db_loaded: bool,
    pub geoip_db_filename: Option<String>,
    pub geoip_directory_hint: String,
    pub total_rx_bps: u64,
    pub total_tx_bps: u64,
    pub active_socket_count: u32,
    pub apps: Vec<AppTrafficRow>,
    pub managed_rules: Vec<ManagedWfpRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BlockApplicationRequest {
    pub executable_path: String,
    pub reauth: ReauthCredential,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnblockApplicationRequest {
    pub rule_id: String,
    pub reauth: ReauthCredential,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListBlockedApplicationsRequest {
    pub client_request_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClearFirewallRulesRequest {
    pub reauth: ReauthCredential,
    #[serde(default)]
    pub client_request_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClearFirewallRulesResponse {
    pub removed_count: u32,
    pub remaining_rules: Vec<ManagedWfpRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RadarAlertRecord {
    pub id: i64,
    pub created_at_utc: String,
    pub severity: PortRiskSeverity,
    pub alert_kind: String,
    pub summary: String,
    pub acknowledged: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RadarSnapshotRequest {
    pub client_request_id: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RunSecurityAuditRequest {
    pub client_request_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AcknowledgeAlertRequest {
    pub alert_id: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RadarSnapshotResponse {
    pub trust_posture: TrustPosture,
    pub network_id: Option<String>,
    pub evaluated_at_utc: Option<String>,
    pub exposure_score: Option<u8>,
    pub arp_status: ArpConsistencyStatus,
    pub active_arp_anomalies: Vec<ArpAnomalyFinding>,
    pub alerts: Vec<RadarAlertRecord>,
    pub deductions: Vec<ScoreDeductionItem>,
    pub upnp_mappings: Vec<UpnpPortMappingRecord>,
    pub router_advisories: Vec<RouterHygieneAdvisory>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TimeMachineSnapshotSummary {
    pub id: i64,
    pub captured_at_utc: String,
    pub network_id: String,
    pub trigger_reason: String,
    pub exposure_score: Option<u8>,
    pub active_socket_count: u32,
    pub live_throughput_bps: u64,
    pub online_count: u32,
    pub total_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TimeMachineSnapshotDetail {
    pub summary: TimeMachineSnapshotSummary,
    pub devices: Vec<DiscoveredDeviceRecord>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListTimeMachineSnapshotsRequest {
    pub client_request_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GetTimeMachineSnapshotRequest {
    pub snapshot_id: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CaptureTimeMachineSnapshotRequest {
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PruneExpiredHistoryRequest {
    pub client_request_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PruneExpiredHistoryResponse {
    pub retention_days: u32,
    pub pruned_snapshots: u32,
    pub pruned_events: u32,
    pub pruned_incidents: u32,
    pub pruned_rule_firings: u32,
    #[serde(default)]
    pub pruned_alerts: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StartIspMonitorRequest {
    pub client_request_id: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StopIspMonitorRequest {
    pub client_request_id: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GetIspStatusRequest {
    pub client_request_id: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListIspIncidentsRequest {
    pub client_request_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExportIspReportRequest {
    pub format: ExportFormat,
    pub mask_sensitive_data: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExportDevicesCsvRequest {
    pub mask_sensitive_data: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExportFileResponse {
    pub filename: String,
    pub directory_hint: String,
    pub format: ExportFormat,
    pub masked: bool,
    pub record_count: u32,
    pub byte_length: u32,
    pub exported_at_utc: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SendWakeOnLanRequest {
    pub mac_address: String,
    pub device_label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SendWakeOnLanResponse {
    pub mac_address: String,
    pub directed_broadcast_ipv4: String,
    pub bytes_sent: u32,
    pub sent_at_utc: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TracerouteHopRecord {
    pub hop: u8,
    pub responder_ipv4: Option<String>,
    pub latency_ms: Option<u32>,
    pub timed_out: bool,
    pub reached_target: bool,
    pub geo: Option<GeoIpResolution>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RunTracerouteRequest {
    pub target_ipv4: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CancelTracerouteRequest {
    pub client_request_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TracerouteResponse {
    pub target_ipv4: String,
    pub completed: bool,
    pub cancelled: bool,
    pub reached_target: bool,
    pub hops: Vec<TracerouteHopRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DnsResolverBenchmarkRow {
    pub resolver_name: String,
    pub resolver_ipv4: String,
    pub is_local_gateway: bool,
    pub probes_sent: u32,
    pub probes_succeeded: u32,
    pub min_ms: Option<u32>,
    pub avg_ms: Option<u32>,
    pub max_ms: Option<u32>,
    pub rank: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RunDnsBenchmarkRequest {
    pub client_request_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DnsBenchmarkResponse {
    pub measured_at_utc: String,
    pub recommended_resolver: Option<String>,
    pub resolvers: Vec<DnsResolverBenchmarkRow>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListAutomationRulesRequest {
    pub client_request_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AutomationRulesOverviewResponse {
    pub rules: Vec<AutomationRuleRecord>,
    pub recent_firings: Vec<RuleFiringRecord>,
    pub sandbox_locked_by_rule: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpsertAutomationRuleRequest {
    pub id: Option<String>,
    pub name: String,
    pub trigger_kind: RuleTriggerKind,
    pub threshold_percent: Option<u8>,
    pub allowed_action: AllowedRuleAction,
    pub cooldown_seconds: u32,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ToggleAutomationRuleRequest {
    pub rule_id: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeleteAutomationRuleRequest {
    pub rule_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TestAutomationRuleRequest {
    pub rule_id: String,
}
