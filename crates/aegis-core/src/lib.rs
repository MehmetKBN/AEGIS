#![forbid(unsafe_code)]

pub mod broker;
pub mod contracts;
pub mod error;
pub mod export;
pub mod network;
pub mod oui;
pub mod parsers;
pub mod radar;
pub mod rules;
pub mod security;
pub mod storage;
pub mod validation;

pub use broker::{
    decode_broker_json_payload, encode_broker_frame, extract_executable_leaf_name,
    is_critical_system_executable, normalize_windows_verbatim_path,
    validate_blockable_executable_path, validate_wfp_rule_id, BrokerCommand, BrokerRequest,
    BrokerResponse, ManagedWfpRule, ProcessEtwCounters, AEGIS_BROKER_PIPE_NAME,
    AEGIS_WFP_PROVIDER_GUID, AEGIS_WFP_SUBLAYER_GUID, CRITICAL_SYSTEM_EXECUTABLES,
    MAX_BROKER_FRAME_BYTES,
};
pub use contracts::{
    AcknowledgeAlertRequest, AdapterKind, AppSettingsRecord, AppTrafficRow, AuditLogEntry,
    AutomationRulesOverviewResponse, BlockApplicationRequest, BootstrapStateRequest,
    BootstrapStateResponse, BrokerConnectionStatus, CancelLanScanRequest,
    CancelTracerouteRequest, CaptureTimeMachineSnapshotRequest, ClearFirewallRulesRequest,
    ClearFirewallRulesResponse, ClearRuleSandboxLockRequest, DeleteAutomationRuleRequest,
    DeviceCategory, DeviceInventoryResponse, DiscoveredDeviceRecord, DnsBenchmarkResponse,
    DnsResolverBenchmarkRow, ExportDevicesCsvRequest, ExportFileResponse, ExportIspReportRequest,
    GetIspStatusRequest, GetTimeMachineSnapshotRequest, InitializeVaultRequest,
    ListAutomationRulesRequest, ListBlockedApplicationsRequest, ListDevicesRequest,
    ListIspIncidentsRequest, ListTimeMachineSnapshotsRequest, LiveNetworkSnapshot,
    LockSessionRequest, PingDeviceRequest, PingDeviceResponse, ProcessConnectionRecord,
    PruneExpiredHistoryRequest, PruneExpiredHistoryResponse, RadarAlertRecord,
    RadarSnapshotRequest, RadarSnapshotResponse, ReauthCredential, ReconnectBrokerRequest,
    RecordUserActivityRequest, ResetCorruptedVaultRequest, RevokeTrustedNetworkRequest,
    RunDnsBenchmarkRequest, RunSecurityAuditRequest, RunTracerouteRequest, ScanPhase,
    ScanProgressPayload, SecurityOverviewRequest, SecurityOverviewResponse,
    SendWakeOnLanRequest, SendWakeOnLanResponse, SessionLockState, SessionStatus,
    StartIspMonitorRequest, StartLanScanRequest, StopIspMonitorRequest, SubsystemReadiness,
    TestAutomationRuleRequest, TimeMachineSnapshotDetail, TimeMachineSnapshotSummary,
    ToggleAutomationRuleRequest, TracerouteHopRecord, TracerouteResponse, TrafficSnapshotRequest,
    TrafficSnapshotResponse, TransportProtocol, TrustCurrentNetworkRequest, TrustDenialReason,
    TrustPosture, TrustedNetworkRecord, UnblockApplicationRequest, UnlockSessionWithPinRequest,
    UnlockSessionWithWindowsHelloRequest, UpdateAppSettingsRequest, UpdateDeviceMetadataRequest,
    UpsertAutomationRuleRequest, VaultProvisioningState, WindowsHelloAvailability,
    WindowsNetworkCategory, WipeLocalDataRequest, WorkspaceReadiness, APP_DISPLAY_NAME,
    DEFAULT_IDLE_TIMEOUT_MINUTES, DEFAULT_RETENTION_DAYS, RESET_CORRUPTED_VAULT_TOKEN,
    TARGET_ARCHITECTURE, WIPE_LOCAL_DATA_TOKEN,
};
pub use error::{IpcError, IpcErrorCode, IpcResult};
pub use export::{
    generate_devices_csv, generate_isp_accountability_pdf, generate_isp_incidents_csv,
    mask_ipv4_address, mask_mac_address, mask_optional_user_label, redact_rfc1918_ipv4s_in_text,
    sanitize_csv_cell, wrap_text_to_width, ExportFormat, IspHealthSample, IspMonitorStatusSnapshot,
    IspOutageIncidentRecord,
};
pub use network::{
    build_wake_on_lan_magic_packet, classify_ipv4_scope, classify_remote_ipv4,
    compute_directed_broadcast_ipv4, compute_ipv4_subnet_cidr, detect_vpn_or_tunnel_adapter,
    enumerate_bounded_scan_targets, is_same_bounded_subnet, is_unicast_mac_str,
    normalize_mac_address, parse_unicast_mac_octets, sanitize_lan_bytes, sanitize_lan_text,
    validate_traceroute_target_ipv4, GeoIpResolution, OfflineMmdbReader, RemoteIpScope,
    SubnetScopeClass, MAX_LAN_STRING_CHARS, MAX_MMDB_DECODED_NODES, MAX_MMDB_FILE_BYTES,
};
pub use oui::{
    classify_device_category, compute_device_display_name, is_generic_placeholder_name,
    is_raw_ssdp_server_or_sdk_string, lookup_oui_vendor,
};
pub use parsers::{
    build_dns_a_query, build_dns_ptr_query, build_mdns_services_query,
    build_nbns_node_status_query, build_ssdp_msearch_payload, parse_dns_a_response,
    parse_dns_ptr_response, parse_mdns_packet, parse_nbns_node_status_response,
    parse_ssdp_headers, parse_upnp_device_xml, validate_ssdp_location_url, MdnsHostRecord,
    NbnsHostRecord, ParserError, SsdpAnnouncement, UpnpDeviceMetadata, ValidatedSsdpLocation,
    MAX_DNS_BENCHMARK_PACKET_BYTES, MAX_DNS_PTR_PACKET_BYTES, MAX_MDNS_PACKET_BYTES,
    MAX_NBNS_PACKET_BYTES, MAX_SSDP_PACKET_BYTES, MAX_UPNP_XML_BYTES,
};
pub use radar::{
    build_soap_get_port_mapping_request, compute_exposure_score,
    extract_upnp_igd_control_endpoints, generate_router_hygiene_advisories,
    is_allowed_upnp_igd_service_type, lookup_defensive_audit_port,
    parse_soap_port_mapping_response, ArpAnomalyFinding, ArpAnomalyKind, ArpConsistencyStatus,
    ArpConsistencyTracker, ArpEvaluationOutcome, ExposureScoreEvaluation, HostOpenPortsInput,
    OpenPortFinding, PortAuditSpec, PortRiskSeverity, RouterHygieneAdvisory, ScoreDeductionItem,
    UpnpPortMappingRecord, ValidatedUpnpControlEndpoint, ALLOWED_UPNP_IGD_SERVICE_TYPES,
    ARP_CONFIRMATION_THRESHOLD, DEFENSIVE_AUDIT_PORTS, MAX_UPNP_PORT_MAPPINGS,
};
pub use rules::{
    default_seeded_rules, validate_automation_rule_input, AllowedRuleAction,
    AutomationRuleRecord, EvaluatedRuleAction, RuleAlertNotification, RuleDryRunPreview,
    RuleEvaluationEngine, RuleFiringRecord, RuleTriggerEvent, RuleTriggerKind,
    DEFAULT_PACKET_LOSS_THRESHOLD_PERCENT, DEFAULT_RULE_COOLDOWN_SECONDS,
    MAX_GLOBAL_RULE_FIRINGS_PER_MINUTE, MAX_RULE_COOLDOWN_SECONDS, MIN_RULE_COOLDOWN_SECONDS,
};
pub use security::{
    compute_pin_lockout_seconds, evaluate_action_authorization, evaluate_network_trust,
    ActionClass, AuthorizationDecision, NetworkTrustEvaluation, RawAdapterObservation,
};
pub use validation::{
    validate_canonical_local_executable_syntax, validate_device_id, validate_idle_timeout_minutes,
    validate_network_nickname, validate_optional_device_nickname, validate_optional_device_notes,
    validate_optional_room_group, validate_pin_format, validate_request_id,
    validate_retention_days, validate_safe_identifier,
};
