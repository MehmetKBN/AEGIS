import { invoke } from "@tauri-apps/api/core";

export type TrustPosture = "passiveSandbox" | "trustedHome";

export type BrokerConnectionStatus =
  | "disconnected"
  | "connecting"
  | "connected"
  | "accessDenied";

export type SessionLockState = "unlockedStandard" | "locked";

export type VaultProvisioningState = "uninitialized" | "ready" | "corrupted";

export type WindowsHelloAvailability =
  | "available"
  | "notConfigured"
  | "deviceNotPresent"
  | "disabledByPolicy"
  | "unavailable";

export type WindowsNetworkCategory =
  | "public"
  | "private"
  | "domainAuthenticated"
  | "unknown";

export type AdapterKind =
  | "ethernet"
  | "wiFi"
  | "vpnTunnel"
  | "virtualOrLoopback"
  | "other";

export type TrustDenialReason =
  | "enrolledTrustedHome"
  | "notEnrolled"
  | "publicNetworkCategory"
  | "unknownNetworkCategory"
  | "vpnOrTunnelInterface"
  | "nonRfc1918Subnet"
  | "missingGatewayMac"
  | "gatewayMacMismatch"
  | "bssidMismatch"
  | "noActiveAdapter"
  | "sessionLocked";

export type DeviceCategory =
  | "gateway"
  | "thisHost"
  | "workstation"
  | "mobile"
  | "ioT"
  | "mediaConsole"
  | "printer"
  | "unknown";

export type PortRiskSeverity = "low" | "medium" | "high" | "critical";

export interface OpenPortFinding {
  readonly port: number;
  readonly serviceName: string;
  readonly severity: PortRiskSeverity;
  readonly riskSummary: string;
}

export type ScanPhase =
  | "idle"
  | "icmpSweep"
  | "protocolEnrichment"
  | "completed"
  | "cancelled";

export interface ScanProgressPayload {
  readonly scanId: string;
  readonly phase: ScanPhase;
  readonly probedHosts: number;
  readonly totalHosts: number;
  readonly discoveredCount: number;
}

export interface DiscoveredDeviceRecord {
  readonly id: string;
  readonly networkId: string;
  readonly macAddress: string;
  readonly ipv4Address: string;
  readonly hostname: string | null;
  readonly vendorOui: string | null;
  readonly autoCategory: DeviceCategory;
  readonly customCategory: DeviceCategory | null;
  readonly effectiveCategory: DeviceCategory;
  readonly nickname: string | null;
  readonly displayName: string;
  readonly roomGroup: string | null;
  readonly notes: string | null;
  readonly services: readonly string[];
  readonly upnpModel: string | null;
  readonly openPorts: readonly OpenPortFinding[];
  readonly isOnline: boolean;
  readonly isGateway: boolean;
  readonly isThisHost: boolean;
  readonly isNewlyDiscovered: boolean;
  readonly latencyMs: number | null;
  readonly firstSeenUtc: string;
  readonly lastSeenUtc: string;
}

export interface DeviceInventoryResponse {
  readonly networkId: string | null;
  readonly trustPosture: TrustPosture;
  readonly isScanning: boolean;
  readonly devices: readonly DiscoveredDeviceRecord[];
}

export interface UpdateDeviceMetadataRequest {
  readonly deviceId: string;
  readonly nickname: string | null;
  readonly roomGroup: string | null;
  readonly customCategory: DeviceCategory | null;
  readonly notes: string | null;
}

export interface PingDeviceResponse {
  readonly deviceId: string;
  readonly ipv4Address: string;
  readonly reachable: boolean;
  readonly latencyMs: number | null;
  readonly checkedAtUtc: string;
  readonly updatedDevice: DiscoveredDeviceRecord;
}

export type SubsystemReadiness =
  | "standby"
  | "notInitialized"
  | "sandboxRestricted"
  | "ready";

export interface SessionStatus {
  readonly vaultState: VaultProvisioningState;
  readonly lockState: SessionLockState;
  readonly windowsHello: WindowsHelloAvailability;
  readonly pinConfigured: boolean;
  readonly failedPinAttempts: number;
  readonly lockoutRemainingSeconds: number;
  readonly idleTimeoutMinutes: number;
}

export interface LiveNetworkSnapshot {
  readonly interfaceName: string;
  readonly interfaceDescription: string;
  readonly interfaceGuid: string;
  readonly networkProfileName: string;
  readonly adapterKind: AdapterKind;
  readonly isVpnOrTunnel: boolean;
  readonly ipv4Address: string | null;
  readonly subnetPrefix: string | null;
  readonly isRfc1918: boolean;
  readonly gatewayIpv4: string | null;
  readonly gatewayMac: string | null;
  readonly wifiBssid: string | null;
  readonly networkCategory: WindowsNetworkCategory;
  readonly eligibleForTrustEnrollment: boolean;
  readonly statusReason: TrustDenialReason;
  readonly matchedTrustedNetworkId: string | null;
  readonly matchedTrustedNetworkName: string | null;
}

export interface TrustedNetworkRecord {
  readonly id: string;
  readonly nickname: string;
  readonly interfaceGuid: string;
  readonly subnetPrefix: string;
  readonly gatewayIpv4: string;
  readonly gatewayMac: string;
  readonly wifiBssid: string | null;
  readonly networkProfileName: string;
  readonly createdAtUtc: string;
  readonly lastMatchedAtUtc: string | null;
}

export interface AuditLogEntry {
  readonly id: number;
  readonly timestampUtc: string;
  readonly category: string;
  readonly eventType: string;
  readonly summary: string;
}

export interface AppSettingsRecord {
  readonly retentionDays: number;
  readonly idleTimeoutMinutes: number;
}

export interface WorkspaceReadiness {
  readonly phaseZeroShellReady: boolean;
  readonly storageEngine: SubsystemReadiness;
  readonly discoveryEngine: SubsystemReadiness;
  readonly telemetryEngine: SubsystemReadiness;
  readonly defenseRadar: SubsystemReadiness;
  readonly rulesEngine: SubsystemReadiness;
}

export interface BootstrapStateResponse {
  readonly appName: string;
  readonly appVersion: string;
  readonly targetArch: string;
  readonly trustPosture: TrustPosture;
  readonly sessionLockState: SessionLockState;
  readonly sessionStatus: SessionStatus;
  readonly brokerStatus: BrokerConnectionStatus;
  readonly securityScore: number | null;
  readonly liveThroughputBps: number;
  readonly activeSocketCount: number;
  readonly sandboxLockedByRule: boolean;
  readonly workspaceReadiness: WorkspaceReadiness;
  readonly liveNetwork: LiveNetworkSnapshot | null;
  readonly clientRequestId: string | null;
}

export interface SecurityOverviewResponse {
  readonly trustPosture: TrustPosture;
  readonly sandboxLockedByRule: boolean;
  readonly liveNetwork: LiveNetworkSnapshot;
  readonly trustedNetworks: readonly TrustedNetworkRecord[];
  readonly settings: AppSettingsRecord;
  readonly recentAuditEntries: readonly AuditLogEntry[];
}

export type RemoteIpScope =
  | "unspecified"
  | "loopback"
  | "lanRfc1918"
  | "linkLocal"
  | "multicast"
  | "carrierGradeNat"
  | "wellKnownPublicDns"
  | "publicInternet";

export interface GeoIpResolution {
  readonly scope: RemoteIpScope;
  readonly countryCode: string | null;
  readonly countryName: string;
  readonly asnLabel: string | null;
}

export type TransportProtocol = "TCP" | "UDP";

export interface ProcessConnectionRecord {
  readonly protocol: TransportProtocol;
  readonly localIpv4: string;
  readonly localPort: number;
  readonly remoteIpv4: string;
  readonly remotePort: number;
  readonly tcpState: string;
  readonly geo: GeoIpResolution;
}

export interface ManagedWfpRule {
  readonly ruleId: string;
  readonly executablePath: string;
  readonly processName: string;
  readonly outboundFilterGuid: string;
  readonly inboundFilterGuid: string;
  readonly createdAtUtc: string;
}

export interface AppTrafficRow {
  readonly rowKey: string;
  readonly pid: number;
  readonly processName: string;
  readonly executablePath: string | null;
  readonly isProtectedSystemApp: boolean;
  readonly isBlockedByAegis: boolean;
  readonly blockedRuleId: string | null;
  readonly tcpSocketCount: number;
  readonly udpSocketCount: number;
  readonly rxBytes: number;
  readonly txBytes: number;
  readonly rxBps: number;
  readonly txBps: number;
  readonly connections: readonly ProcessConnectionRecord[];
}

export interface TrafficSnapshotResponse {
  readonly capturedAtUtc: string;
  readonly brokerStatus: BrokerConnectionStatus;
  readonly etwActive: boolean;
  readonly geoipDbLoaded: boolean;
  readonly geoipDbFilename: string | null;
  readonly geoipDirectoryHint: string;
  readonly totalRxBps: number;
  readonly totalTxBps: number;
  readonly activeSocketCount: number;
  readonly apps: readonly AppTrafficRow[];
  readonly managedRules: readonly ManagedWfpRule[];
}

export interface ClearFirewallRulesResponse {
  readonly removedCount: number;
  readonly remainingRules: readonly ManagedWfpRule[];
}

export type ArpConsistencyStatus =
  | "healthyVerified"
  | "pendingConfirmation"
  | "anomalyConfirmed"
  | "standbySandbox";

export type ArpAnomalyKind =
  | "gatewayMacChanged"
  | "duplicateMacClaimed"
  | "rapidIpMacFlip";

export interface ArpAnomalyFinding {
  readonly kind: ArpAnomalyKind;
  readonly severity: PortRiskSeverity;
  readonly signatureKey: string;
  readonly summary: string;
}

export interface RadarAlertRecord {
  readonly id: number;
  readonly createdAtUtc: string;
  readonly severity: PortRiskSeverity;
  readonly alertKind: string;
  readonly summary: string;
  readonly acknowledged: boolean;
}

export interface ScoreDeductionItem {
  readonly code: string;
  readonly label: string;
  readonly pointsDeducted: number;
  readonly affectedTarget: string;
}

export interface UpnpPortMappingRecord {
  readonly externalPort: number;
  readonly protocol: string;
  readonly internalClient: string;
  readonly internalPort: number;
  readonly enabled: boolean;
  readonly description: string;
  readonly leaseDurationSeconds: number;
}

export interface RouterHygieneAdvisory {
  readonly id: string;
  readonly priority: PortRiskSeverity;
  readonly title: string;
  readonly recommendation: string;
  readonly detectedLocally: boolean;
}

export interface RadarSnapshotResponse {
  readonly trustPosture: TrustPosture;
  readonly networkId: string | null;
  readonly evaluatedAtUtc: string | null;
  readonly exposureScore: number | null;
  readonly arpStatus: ArpConsistencyStatus;
  readonly activeArpAnomalies: readonly ArpAnomalyFinding[];
  readonly alerts: readonly RadarAlertRecord[];
  readonly deductions: readonly ScoreDeductionItem[];
  readonly upnpMappings: readonly UpnpPortMappingRecord[];
  readonly routerAdvisories: readonly RouterHygieneAdvisory[];
}

export type ReauthCredential =
  | { readonly method: "windowsHello" }
  | { readonly method: "pin"; readonly pin: string };

export type IpcErrorCode =
  | "INVALID_INPUT"
  | "VAULT_SETUP_REQUIRED"
  | "SESSION_LOCKED"
  | "AUTH_FAILED"
  | "AUTH_LOCKED_OUT"
  | "WINDOWS_HELLO_UNAVAILABLE"
  | "WINDOWS_HELLO_CANCELLED"
  | "SANDBOX_RESTRICTED"
  | "NETWORK_INELIGIBLE_FOR_TRUST"
  | "UNAUTHORIZED_ACTION"
  | "BROKER_UNAVAILABLE"
  | "VAULT_CORRUPTED"
  | "STORAGE_FAILURE"
  | "RESOURCE_NOT_READY"
  | "RATE_LIMITED"
  | "INTERNAL_FAILURE";

export type SanitizedMessageKey =
  | "ERR_IPC_INVALID_INPUT"
  | "ERR_IPC_VAULT_SETUP_REQUIRED"
  | "ERR_IPC_SESSION_LOCKED"
  | "ERR_IPC_AUTH_FAILED"
  | "ERR_IPC_AUTH_LOCKED_OUT"
  | "ERR_IPC_WINDOWS_HELLO_UNAVAILABLE"
  | "ERR_IPC_WINDOWS_HELLO_CANCELLED"
  | "ERR_IPC_SANDBOX_RESTRICTED"
  | "ERR_IPC_NETWORK_INELIGIBLE"
  | "ERR_IPC_UNAUTHORIZED_ACTION"
  | "ERR_IPC_BROKER_UNAVAILABLE"
  | "ERR_IPC_VAULT_CORRUPTED"
  | "ERR_IPC_STORAGE_FAILURE"
  | "ERR_IPC_RESOURCE_NOT_READY"
  | "ERR_IPC_RATE_LIMITED"
  | "ERR_IPC_INTERNAL_FAILURE"
  | "ERR_IPC_BRIDGE_UNAVAILABLE";

export interface SanitizedIpcError {
  readonly code: IpcErrorCode;
  readonly messageKey: SanitizedMessageKey;
  readonly correlationId: string | null;
  readonly retryAfterSeconds: number | null;
}

export type IpcOutcome<T> =
  | { readonly ok: true; readonly data: T }
  | { readonly ok: false; readonly error: SanitizedIpcError };

const VALID_MESSAGE_KEYS: ReadonlySet<SanitizedMessageKey> =
  new Set<SanitizedMessageKey>([
    "ERR_IPC_INVALID_INPUT",
    "ERR_IPC_VAULT_SETUP_REQUIRED",
    "ERR_IPC_SESSION_LOCKED",
    "ERR_IPC_AUTH_FAILED",
    "ERR_IPC_AUTH_LOCKED_OUT",
    "ERR_IPC_WINDOWS_HELLO_UNAVAILABLE",
    "ERR_IPC_WINDOWS_HELLO_CANCELLED",
    "ERR_IPC_SANDBOX_RESTRICTED",
    "ERR_IPC_NETWORK_INELIGIBLE",
    "ERR_IPC_UNAUTHORIZED_ACTION",
    "ERR_IPC_BROKER_UNAVAILABLE",
    "ERR_IPC_VAULT_CORRUPTED",
    "ERR_IPC_STORAGE_FAILURE",
    "ERR_IPC_RESOURCE_NOT_READY",
    "ERR_IPC_RATE_LIMITED",
    "ERR_IPC_INTERNAL_FAILURE",
    "ERR_IPC_BRIDGE_UNAVAILABLE",
  ]);

const VALID_ERROR_CODES: ReadonlySet<IpcErrorCode> = new Set<IpcErrorCode>([
  "INVALID_INPUT",
  "VAULT_SETUP_REQUIRED",
  "SESSION_LOCKED",
  "AUTH_FAILED",
  "AUTH_LOCKED_OUT",
  "WINDOWS_HELLO_UNAVAILABLE",
  "WINDOWS_HELLO_CANCELLED",
  "SANDBOX_RESTRICTED",
  "NETWORK_INELIGIBLE_FOR_TRUST",
  "UNAUTHORIZED_ACTION",
  "BROKER_UNAVAILABLE",
  "VAULT_CORRUPTED",
  "STORAGE_FAILURE",
  "RESOURCE_NOT_READY",
  "RATE_LIMITED",
  "INTERNAL_FAILURE",
]);

function isRecord(candidate: unknown): candidate is Record<string, unknown> {
  return typeof candidate === "object" && candidate !== null;
}

function isKnownErrorCode(candidate: unknown): candidate is IpcErrorCode {
  return (
    typeof candidate === "string" &&
    VALID_ERROR_CODES.has(candidate as IpcErrorCode)
  );
}

function isKnownMessageKey(
  candidate: unknown,
): candidate is SanitizedMessageKey {
  return (
    typeof candidate === "string" &&
    VALID_MESSAGE_KEYS.has(candidate as SanitizedMessageKey)
  );
}

export function hasTauriInternals(): boolean {
  if (typeof window === "undefined") {
    return false;
  }
  const hostWindow = window as unknown as Record<string, unknown>;
  return isRecord(hostWindow["__TAURI_INTERNALS__"]);
}

export function normalizeIpcError(caught: unknown): SanitizedIpcError {
  if (isRecord(caught)) {
    const rawCode = caught["code"];
    const rawKey = caught["messageKey"];
    const rawCorrelation = caught["correlationId"];
    const rawRetry = caught["retryAfterSeconds"];

    if (isKnownErrorCode(rawCode) && isKnownMessageKey(rawKey)) {
      return {
        code: rawCode,
        messageKey: rawKey,
        correlationId:
          typeof rawCorrelation === "string" ? rawCorrelation : null,
        retryAfterSeconds: typeof rawRetry === "number" ? rawRetry : null,
      };
    }
  }

  if (!hasTauriInternals()) {
    return {
      code: "RESOURCE_NOT_READY",
      messageKey: "ERR_IPC_BRIDGE_UNAVAILABLE",
      correlationId: null,
      retryAfterSeconds: null,
    };
  }

  return {
    code: "INTERNAL_FAILURE",
    messageKey: "ERR_IPC_INTERNAL_FAILURE",
    correlationId: null,
    retryAfterSeconds: null,
  };
}

async function callIpc<T>(
  command: string,
  args?: Record<string, unknown>,
): Promise<IpcOutcome<T>> {
  if (!hasTauriInternals()) {
    return {
      ok: false,
      error: {
        code: "RESOURCE_NOT_READY",
        messageKey: "ERR_IPC_BRIDGE_UNAVAILABLE",
        correlationId: null,
        retryAfterSeconds: null,
      },
    };
  }

  try {
    const data = await invoke<T>(command, args);
    return { ok: true, data };
  } catch (caught: unknown) {
    return { ok: false, error: normalizeIpcError(caught) };
  }
}

export const FAIL_CLOSED_BOOTSTRAP_FALLBACK: BootstrapStateResponse = {
  appName: "AEGIS // LAN",
  appVersion: "1.0.0",
  targetArch: "x86_64-pc-windows-msvc",
  trustPosture: "passiveSandbox",
  sessionLockState: "locked",
  sessionStatus: {
    vaultState: "uninitialized",
    lockState: "locked",
    windowsHello: "unavailable",
    pinConfigured: false,
    failedPinAttempts: 0,
    lockoutRemainingSeconds: 0,
    idleTimeoutMinutes: 15,
  },
  brokerStatus: "disconnected",
  securityScore: null,
  liveThroughputBps: 0,
  activeSocketCount: 0,
  sandboxLockedByRule: false,
  workspaceReadiness: {
    phaseZeroShellReady: true,
    storageEngine: "standby",
    discoveryEngine: "sandboxRestricted",
    telemetryEngine: "standby",
    defenseRadar: "standby",
    rulesEngine: "notInitialized",
  },
  liveNetwork: null,
  clientRequestId: null,
};

export function getBootstrapState(
  clientRequestId: string,
): Promise<IpcOutcome<BootstrapStateResponse>> {
  return callIpc<BootstrapStateResponse>("get_bootstrap_state", {
    request: { clientRequestId },
  });
}

export function initializeVault(
  pin: string,
  idleTimeoutMinutes: number,
): Promise<IpcOutcome<BootstrapStateResponse>> {
  return callIpc<BootstrapStateResponse>("initialize_vault", {
    request: { pin, idleTimeoutMinutes },
  });
}

export function unlockSessionWithPin(
  pin: string,
): Promise<IpcOutcome<BootstrapStateResponse>> {
  return callIpc<BootstrapStateResponse>("unlock_session_with_pin", {
    request: { pin },
  });
}

export function unlockSessionWithWindowsHello(): Promise<
  IpcOutcome<BootstrapStateResponse>
> {
  return callIpc<BootstrapStateResponse>("unlock_session_with_windows_hello", {
    request: {},
  });
}

export function lockSession(): Promise<IpcOutcome<BootstrapStateResponse>> {
  return callIpc<BootstrapStateResponse>("lock_session", {
    request: {},
  });
}

export function recordUserActivity(): Promise<IpcOutcome<null>> {
  return callIpc<null>("record_user_activity", {
    request: {},
  });
}

export function getSecurityOverview(): Promise<
  IpcOutcome<SecurityOverviewResponse>
> {
  return callIpc<SecurityOverviewResponse>("get_security_overview", {
    request: {},
  });
}

export function refreshNetworkPosture(): Promise<
  IpcOutcome<SecurityOverviewResponse>
> {
  return callIpc<SecurityOverviewResponse>("refresh_network_posture", {
    request: {},
  });
}

export function trustCurrentNetwork(
  nickname: string,
  reauth: ReauthCredential,
): Promise<IpcOutcome<SecurityOverviewResponse>> {
  return callIpc<SecurityOverviewResponse>("trust_current_network", {
    request: { nickname, reauth },
  });
}

export function revokeTrustedNetwork(
  networkId: string,
  reauth: ReauthCredential,
): Promise<IpcOutcome<SecurityOverviewResponse>> {
  return callIpc<SecurityOverviewResponse>("revoke_trusted_network", {
    request: { networkId, reauth },
  });
}

export function clearRuleSandboxLock(
  reauth: ReauthCredential,
): Promise<IpcOutcome<SecurityOverviewResponse>> {
  return callIpc<SecurityOverviewResponse>("clear_rule_sandbox_lock", {
    request: { reauth },
  });
}

export function updateAppSettings(
  retentionDays: number,
  idleTimeoutMinutes: number,
): Promise<IpcOutcome<SecurityOverviewResponse>> {
  return callIpc<SecurityOverviewResponse>("update_app_settings", {
    request: { retentionDays, idleTimeoutMinutes },
  });
}

export function wipeLocalData(
  confirmationToken: string,
  reauth: ReauthCredential,
): Promise<IpcOutcome<SecurityOverviewResponse>> {
  return callIpc<SecurityOverviewResponse>("wipe_local_data", {
    request: { confirmationToken, reauth },
  });
}

export function resetCorruptedVault(
  confirmationToken: string,
): Promise<IpcOutcome<BootstrapStateResponse>> {
  return callIpc<BootstrapStateResponse>("reset_corrupted_vault", {
    request: { confirmationToken },
  });
}

export function listDevices(): Promise<IpcOutcome<DeviceInventoryResponse>> {
  return callIpc<DeviceInventoryResponse>("list_devices", {
    request: {},
  });
}

export function startLanScan(): Promise<IpcOutcome<DeviceInventoryResponse>> {
  return callIpc<DeviceInventoryResponse>("start_lan_scan", {
    request: {},
  });
}

export function cancelLanScan(): Promise<IpcOutcome<DeviceInventoryResponse>> {
  return callIpc<DeviceInventoryResponse>("cancel_lan_scan", {
    request: {},
  });
}

export function updateDeviceMetadata(
  request: UpdateDeviceMetadataRequest,
): Promise<IpcOutcome<DiscoveredDeviceRecord>> {
  return callIpc<DiscoveredDeviceRecord>("update_device_metadata", {
    request,
  });
}

export function pingDevice(
  deviceId: string,
): Promise<IpcOutcome<PingDeviceResponse>> {
  return callIpc<PingDeviceResponse>("ping_device", {
    request: { deviceId },
  });
}

export function getTrafficSnapshot(): Promise<
  IpcOutcome<TrafficSnapshotResponse>
> {
  return callIpc<TrafficSnapshotResponse>("get_traffic_snapshot", {
    request: {},
  });
}

export function reconnectBroker(): Promise<
  IpcOutcome<TrafficSnapshotResponse>
> {
  return callIpc<TrafficSnapshotResponse>("reconnect_broker", {
    request: {},
  });
}

export function blockApplication(
  executablePath: string,
  reauth: ReauthCredential,
): Promise<IpcOutcome<ManagedWfpRule>> {
  return callIpc<ManagedWfpRule>("block_application", {
    request: { executablePath, reauth },
  });
}

export function unblockApplication(
  ruleId: string,
  reauth: ReauthCredential,
): Promise<IpcOutcome<readonly ManagedWfpRule[]>> {
  return callIpc<readonly ManagedWfpRule[]>("unblock_application", {
    request: { ruleId, reauth },
  });
}

export function listBlockedApplications(): Promise<
  IpcOutcome<readonly ManagedWfpRule[]>
> {
  return callIpc<readonly ManagedWfpRule[]>("list_blocked_applications", {
    request: {},
  });
}

export function clearAllAegisFirewallRules(
  reauth: ReauthCredential,
): Promise<IpcOutcome<ClearFirewallRulesResponse>> {
  return callIpc<ClearFirewallRulesResponse>(
    "clear_all_aegis_firewall_rules",
    {
      request: { reauth },
    },
  );
}

export function getRadarSnapshot(): Promise<IpcOutcome<RadarSnapshotResponse>> {
  return callIpc<RadarSnapshotResponse>("get_radar_snapshot", {
    request: {},
  });
}

export function runSecurityAudit(): Promise<IpcOutcome<RadarSnapshotResponse>> {
  return callIpc<RadarSnapshotResponse>("run_security_audit", {
    request: {},
  });
}

export function acknowledgeAlert(
  alertId: number,
): Promise<IpcOutcome<RadarSnapshotResponse>> {
  return callIpc<RadarSnapshotResponse>("acknowledge_alert", {
    request: { alertId },
  });
}

export interface TimeMachineSnapshotSummary {
  readonly id: number;
  readonly capturedAtUtc: string;
  readonly networkId: string;
  readonly triggerReason: string;
  readonly exposureScore: number | null;
  readonly activeSocketCount: number;
  readonly liveThroughputBps: number;
  readonly onlineCount: number;
  readonly totalCount: number;
}

export interface TimeMachineSnapshotDetail {
  readonly summary: TimeMachineSnapshotSummary;
  readonly devices: readonly DiscoveredDeviceRecord[];
}

export interface PruneExpiredHistoryResponse {
  readonly retentionDays: number;
  readonly prunedSnapshots: number;
  readonly prunedEvents: number;
  readonly prunedIncidents: number;
  readonly prunedRuleFirings: number;
  readonly prunedAlerts: number;
}

export type ExportFormat = "csv" | "pdf";

export interface IspHealthSample {
  readonly sampledAtUtc: string;
  readonly gatewayLatencyMs: number | null;
  readonly cloudflareLatencyMs: number | null;
  readonly quad9LatencyMs: number | null;
  readonly gatewayReachable: boolean;
  readonly upstreamReachable: boolean;
}

export interface IspOutageIncidentRecord {
  readonly id: number;
  readonly startedAtUtc: string;
  readonly endedAtUtc: string | null;
  readonly durationSeconds: number;
  readonly peakLossPercent: number;
  readonly faultScope: string;
  readonly summary: string;
}

export interface IspMonitorStatusSnapshot {
  readonly isRunning: boolean;
  readonly lastCheckedAtUtc: string | null;
  readonly gatewayIpv4: string | null;
  readonly gatewayLatencyMs: number | null;
  readonly publicDnsLatencyMs: number | null;
  readonly jitterMs: number;
  readonly rollingPacketLossPercent: number;
  readonly totalProbesSent: number;
  readonly totalProbesLost: number;
  readonly activeIncident: IspOutageIncidentRecord | null;
  readonly recentSamples: readonly IspHealthSample[];
}

export interface ExportFileResponse {
  readonly filename: string;
  readonly directoryHint: string;
  readonly format: ExportFormat;
  readonly masked: boolean;
  readonly recordCount: number;
  readonly byteLength: number;
  readonly exportedAtUtc: string;
}

export interface SendWakeOnLanResponse {
  readonly macAddress: string;
  readonly directedBroadcastIpv4: string;
  readonly bytesSent: number;
  readonly sentAtUtc: string;
}

export interface TracerouteHopRecord {
  readonly hop: number;
  readonly responderIpv4: string | null;
  readonly latencyMs: number | null;
  readonly timedOut: boolean;
  readonly reachedTarget: boolean;
  readonly geo: GeoIpResolution | null;
}

export interface TracerouteResponse {
  readonly targetIpv4: string;
  readonly completed: boolean;
  readonly cancelled: boolean;
  readonly reachedTarget: boolean;
  readonly hops: readonly TracerouteHopRecord[];
}

export interface DnsResolverBenchmarkRow {
  readonly resolverName: string;
  readonly resolverIpv4: string;
  readonly isLocalGateway: boolean;
  readonly probesSent: number;
  readonly probesSucceeded: number;
  readonly minMs: number | null;
  readonly avgMs: number | null;
  readonly maxMs: number | null;
  readonly rank: number | null;
}

export interface DnsBenchmarkResponse {
  readonly measuredAtUtc: string;
  readonly recommendedResolver: string | null;
  readonly resolvers: readonly DnsResolverBenchmarkRow[];
}

export type RuleTriggerKind =
  | "unknownMacJoined"
  | "gatewayMacChanged"
  | "upnpPortOpened"
  | "ispPacketLossThreshold";

export type AllowedRuleAction =
  | "notify"
  | "logSnapshot"
  | "startIspIncident"
  | "lockSensitiveActions";

export interface AutomationRuleRecord {
  readonly id: string;
  readonly name: string;
  readonly triggerKind: RuleTriggerKind;
  readonly thresholdPercent: number | null;
  readonly allowedAction: AllowedRuleAction;
  readonly cooldownSeconds: number;
  readonly enabled: boolean;
  readonly lastFiredAtUtc: string | null;
  readonly fireCount: number;
}

export interface RuleFiringRecord {
  readonly id: number;
  readonly ruleId: string;
  readonly ruleName: string;
  readonly triggerKind: RuleTriggerKind;
  readonly actionTaken: AllowedRuleAction;
  readonly firedAtUtc: string;
  readonly summary: string;
}

export interface RuleAlertNotification {
  readonly ruleId: string;
  readonly ruleName: string;
  readonly triggerKind: RuleTriggerKind;
  readonly actionTaken: AllowedRuleAction;
  readonly firedAtUtc: string;
  readonly summary: string;
}

export interface RuleDryRunPreview {
  readonly ruleId: string;
  readonly ruleName: string;
  readonly triggerKind: RuleTriggerKind;
  readonly allowedAction: AllowedRuleAction;
  readonly wouldFireOnSample: boolean;
  readonly cooldownReady: boolean;
  readonly cooldownRemainingSeconds: number;
  readonly simulatedEventSummary: string;
  readonly simulatedActionDescription: string;
}

export interface AutomationRulesOverviewResponse {
  readonly rules: readonly AutomationRuleRecord[];
  readonly recentFirings: readonly RuleFiringRecord[];
  readonly sandboxLockedByRule: boolean;
}

export interface UpsertAutomationRuleInput {
  readonly id: string | null;
  readonly name: string;
  readonly triggerKind: RuleTriggerKind;
  readonly thresholdPercent: number | null;
  readonly allowedAction: AllowedRuleAction;
  readonly cooldownSeconds: number;
  readonly enabled: boolean;
}

export function listTimeMachineSnapshots(): Promise<
  IpcOutcome<readonly TimeMachineSnapshotSummary[]>
> {
  return callIpc<readonly TimeMachineSnapshotSummary[]>(
    "list_time_machine_snapshots",
    {
      request: {},
    },
  );
}

export function getTimeMachineSnapshot(
  snapshotId: number,
): Promise<IpcOutcome<TimeMachineSnapshotDetail>> {
  return callIpc<TimeMachineSnapshotDetail>("get_time_machine_snapshot", {
    request: { snapshotId },
  });
}

export function captureTimeMachineSnapshot(
  reason?: string,
): Promise<IpcOutcome<TimeMachineSnapshotSummary>> {
  return callIpc<TimeMachineSnapshotSummary>("capture_time_machine_snapshot", {
    request: { reason: reason ?? null },
  });
}

export function pruneExpiredHistory(): Promise<
  IpcOutcome<PruneExpiredHistoryResponse>
> {
  return callIpc<PruneExpiredHistoryResponse>("prune_expired_history", {
    request: {},
  });
}

export function startIspMonitor(): Promise<
  IpcOutcome<IspMonitorStatusSnapshot>
> {
  return callIpc<IspMonitorStatusSnapshot>("start_isp_monitor", {
    request: {},
  });
}

export function stopIspMonitor(): Promise<
  IpcOutcome<IspMonitorStatusSnapshot>
> {
  return callIpc<IspMonitorStatusSnapshot>("stop_isp_monitor", {
    request: {},
  });
}

export function getIspStatus(): Promise<IpcOutcome<IspMonitorStatusSnapshot>> {
  return callIpc<IspMonitorStatusSnapshot>("get_isp_status", {
    request: {},
  });
}

export function listIspIncidents(): Promise<
  IpcOutcome<readonly IspOutageIncidentRecord[]>
> {
  return callIpc<readonly IspOutageIncidentRecord[]>("list_isp_incidents", {
    request: {},
  });
}

export function exportIspReport(
  format: ExportFormat,
  maskSensitiveData: boolean,
): Promise<IpcOutcome<ExportFileResponse>> {
  return callIpc<ExportFileResponse>("export_isp_report", {
    request: { format, maskSensitiveData },
  });
}

export function exportDevicesCsv(
  maskSensitiveData: boolean,
): Promise<IpcOutcome<ExportFileResponse>> {
  return callIpc<ExportFileResponse>("export_devices_csv", {
    request: { maskSensitiveData },
  });
}

export function sendWakeOnLan(
  macAddress: string,
  deviceLabel?: string,
): Promise<IpcOutcome<SendWakeOnLanResponse>> {
  return callIpc<SendWakeOnLanResponse>("send_wake_on_lan", {
    request: { macAddress, deviceLabel: deviceLabel ?? null },
  });
}

export function runTraceroute(
  targetIpv4: string,
): Promise<IpcOutcome<TracerouteResponse>> {
  return callIpc<TracerouteResponse>("run_traceroute", {
    request: { targetIpv4 },
  });
}

export function cancelTraceroute(): Promise<IpcOutcome<null>> {
  return callIpc<null>("cancel_traceroute", {
    request: {},
  });
}

export function runDnsBenchmark(): Promise<IpcOutcome<DnsBenchmarkResponse>> {
  return callIpc<DnsBenchmarkResponse>("run_dns_benchmark", {
    request: {},
  });
}

export function listAutomationRules(): Promise<
  IpcOutcome<AutomationRulesOverviewResponse>
> {
  return callIpc<AutomationRulesOverviewResponse>("list_automation_rules", {
    request: {},
  });
}

export function upsertAutomationRule(
  input: UpsertAutomationRuleInput,
): Promise<IpcOutcome<AutomationRulesOverviewResponse>> {
  return callIpc<AutomationRulesOverviewResponse>("upsert_automation_rule", {
    request: input,
  });
}

export function toggleAutomationRule(
  ruleId: string,
  enabled: boolean,
): Promise<IpcOutcome<AutomationRulesOverviewResponse>> {
  return callIpc<AutomationRulesOverviewResponse>("toggle_automation_rule", {
    request: { ruleId, enabled },
  });
}

export function deleteAutomationRule(
  ruleId: string,
): Promise<IpcOutcome<AutomationRulesOverviewResponse>> {
  return callIpc<AutomationRulesOverviewResponse>("delete_automation_rule", {
    request: { ruleId },
  });
}

export function testAutomationRule(
  ruleId: string,
): Promise<IpcOutcome<RuleDryRunPreview>> {
  return callIpc<RuleDryRunPreview>("test_automation_rule", {
    request: { ruleId },
  });
}
