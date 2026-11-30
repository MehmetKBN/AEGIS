import {
  Fragment,
  useCallback,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { StepUpModal } from "../../components/StepUpModal";
import {
  CornerFramePanel,
  TacticalBadge,
} from "../../components/TacticalPrimitives";
import {
  blockApplication,
  clearAllAegisFirewallRules,
  getTrafficSnapshot,
  reconnectBroker,
  unblockApplication,
  type AppTrafficRow,
  type BootstrapStateResponse,
  type ReauthCredential,
  type RemoteIpScope,
  type SanitizedIpcError,
  type TrafficSnapshotResponse,
} from "../../lib/ipc";
import { EN } from "../../locales/en";
import type { EventSeverity } from "../../types/navigation";

interface TrafficViewProps {
  readonly bootstrap: BootstrapStateResponse;
  readonly onAppendEvent: (severity: EventSeverity, message: string) => void;
}

type TrafficFilterMode = "all" | "external" | "blocked";

type PendingFirewallStepUp =
  | {
      readonly kind: "block";
      readonly executablePath: string;
      readonly processName: string;
      readonly rowKey: string;
    }
  | {
      readonly kind: "unblock";
      readonly ruleId: string;
      readonly processLabel: string;
      readonly rowKey: string;
    }
  | { readonly kind: "clearAll" };

function formatBitrate(bps: number): string {
  if (bps <= 0) {
    return "0.0 Kbps";
  }
  if (bps >= 1_000_000) {
    return `${(bps / 1_000_000).toFixed(2)} Mbps`;
  }
  return `${(bps / 1_000).toFixed(1)} Kbps`;
}

function formatByteTotal(bytes: number): string {
  if (bytes <= 0) {
    return "0 B";
  }
  if (bytes >= 1_073_741_824) {
    return `${(bytes / 1_073_741_824).toFixed(2)} GB`;
  }
  if (bytes >= 1_048_576) {
    return `${(bytes / 1_048_576).toFixed(1)} MB`;
  }
  if (bytes >= 1_024) {
    return `${(bytes / 1_024).toFixed(1)} KB`;
  }
  return `${bytes} B`;
}

function scopeTone(
  scope: RemoteIpScope,
): "neutral" | "cyan" | "green" | "amber" {
  switch (scope) {
    case "lanRfc1918":
      return "green";
    case "wellKnownPublicDns":
      return "cyan";
    case "publicInternet":
      return "amber";
    case "loopback":
    case "linkLocal":
    case "multicast":
    case "carrierGradeNat":
    case "unspecified":
      return "neutral";
  }
}

function collectRowScopeBadges(row: AppTrafficRow): readonly {
  readonly key: string;
  readonly label: string;
  readonly tone: "neutral" | "cyan" | "green" | "amber";
}[] {
  const map = new Map<
    string,
    {
      readonly key: string;
      readonly label: string;
      readonly tone: "neutral" | "cyan" | "green" | "amber";
    }
  >();

  for (const conn of row.connections) {
    if (conn.geo.scope === "unspecified") {
      continue;
    }
    const label =
      conn.geo.countryCode !== null
        ? `${conn.geo.countryCode} · ${conn.geo.countryName}`
        : conn.geo.countryName;
    if (!map.has(label) && map.size < 3) {
      map.set(label, {
        key: label,
        label,
        tone: scopeTone(conn.geo.scope),
      });
    }
  }

  return Array.from(map.values());
}

export function TrafficView({
  bootstrap,
  onAppendEvent,
}: TrafficViewProps): ReactNode {
  const [snapshot, setSnapshot] = useState<TrafficSnapshotResponse | null>(
    null,
  );
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [filterMode, setFilterMode] = useState<TrafficFilterMode>("all");
  const [expandedRowKey, setExpandedRowKey] = useState<string | null>(null);
  const [reconnecting, setReconnecting] = useState<boolean>(false);
  const [clearingAll, setClearingAll] = useState<boolean>(false);
  const [busyRowKey, setBusyRowKey] = useState<string | null>(null);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [pendingStepUp, setPendingStepUp] =
    useState<PendingFirewallStepUp | null>(null);
  const [stepUpBusy, setStepUpBusy] = useState<boolean>(false);
  const [stepUpError, setStepUpError] = useState<SanitizedIpcError | null>(
    null,
  );

  const loadSnapshot = useCallback(async () => {
    if (bootstrap.sessionLockState !== "unlockedStandard") {
      return;
    }
    const res = await getTrafficSnapshot();
    if (res.ok) {
      setSnapshot(res.data);
    }
  }, [bootstrap.sessionLockState]);

  useEffect(() => {
    void loadSnapshot();
    if (bootstrap.sessionLockState !== "unlockedStandard") {
      return;
    }
    const interval = window.setInterval(() => {
      void loadSnapshot();
    }, 3_500);
    return () => {
      window.clearInterval(interval);
    };
  }, [bootstrap.sessionLockState, loadSnapshot]);

  const handleReconnectBroker = async () => {
    setErrorBanner(null);
    setReconnecting(true);
    const res = await reconnectBroker();
    setReconnecting(false);

    if (res.ok) {
      setSnapshot(res.data);
      if (res.data.brokerStatus === "connected") {
        onAppendEvent("green", EN.bottomStrip.events.brokerConnected);
      } else {
        onAppendEvent("amber", EN.bottomStrip.events.brokerDisconnected);
      }
      return;
    }
    setErrorBanner(EN.ipc.errors[res.error.messageKey]);
  };

  const handleBlockApp = (row: AppTrafficRow) => {
    if (row.executablePath === null || row.isProtectedSystemApp) {
      return;
    }
    setErrorBanner(null);
    setStepUpError(null);
    setPendingStepUp({
      kind: "block",
      executablePath: row.executablePath,
      processName: row.processName,
      rowKey: row.rowKey,
    });
  };

  const handleUnblockRule = (
    ruleId: string,
    rowKey: string,
    processLabel: string,
  ) => {
    setErrorBanner(null);
    setStepUpError(null);
    setPendingStepUp({
      kind: "unblock",
      ruleId,
      processLabel,
      rowKey,
    });
  };

  const handleClearAllRules = () => {
    setErrorBanner(null);
    setStepUpError(null);
    setPendingStepUp({ kind: "clearAll" });
  };

  const handleConfirmStepUp = async (credential: ReauthCredential) => {
    if (pendingStepUp === null) {
      return;
    }
    setStepUpError(null);
    setStepUpBusy(true);

    if (pendingStepUp.kind === "block") {
      setBusyRowKey(pendingStepUp.rowKey);
      const res = await blockApplication(
        pendingStepUp.executablePath,
        credential,
      );
      setBusyRowKey(null);
      setStepUpBusy(false);
      if (res.ok) {
        setPendingStepUp(null);
        onAppendEvent("amber", EN.bottomStrip.events.appBlocked);
        await loadSnapshot();
        return;
      }
      setStepUpError(res.error);
      return;
    }

    if (pendingStepUp.kind === "unblock") {
      setBusyRowKey(pendingStepUp.rowKey);
      const res = await unblockApplication(pendingStepUp.ruleId, credential);
      setBusyRowKey(null);
      setStepUpBusy(false);
      if (res.ok) {
        setPendingStepUp(null);
        onAppendEvent("cyan", EN.bottomStrip.events.appUnblocked);
        await loadSnapshot();
        return;
      }
      setStepUpError(res.error);
      return;
    }

    setClearingAll(true);
    const res = await clearAllAegisFirewallRules(credential);
    setClearingAll(false);
    setStepUpBusy(false);
    if (res.ok) {
      setPendingStepUp(null);
      onAppendEvent("green", EN.bottomStrip.events.allRulesCleared);
      await loadSnapshot();
      return;
    }
    setStepUpError(res.error);
  };

  const filteredApps = useMemo(() => {
    const apps = snapshot?.apps ?? [];
    const normalizedQuery = searchQuery.trim().toLowerCase();

    return apps.filter((row) => {
      if (filterMode === "blocked" && !row.isBlockedByAegis) {
        return false;
      }
      if (filterMode === "external") {
        const hasRemote = row.connections.some(
          (c) =>
            c.geo.scope !== "unspecified" &&
            c.geo.scope !== "loopback",
        );
        if (!hasRemote) {
          return false;
        }
      }
      if (normalizedQuery.length === 0) {
        return true;
      }
      if (row.processName.toLowerCase().includes(normalizedQuery)) {
        return true;
      }
      if (String(row.pid).includes(normalizedQuery)) {
        return true;
      }
      if (
        row.executablePath !== null &&
        row.executablePath.toLowerCase().includes(normalizedQuery)
      ) {
        return true;
      }
      return row.connections.some(
        (c) =>
          c.remoteIpv4.includes(normalizedQuery) ||
          c.geo.countryName.toLowerCase().includes(normalizedQuery),
      );
    });
  }, [filterMode, searchQuery, snapshot]);

  const effectiveBroker = snapshot?.brokerStatus ?? bootstrap.brokerStatus;
  const brokerConnected = effectiveBroker === "connected";

  return (
    <div className="space-y-4 p-4">
      <div className="flex flex-wrap items-center justify-between gap-3 border border-[#1E2A35] bg-[#0C1014] px-4 py-3">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="font-hud text-[17px] font-semibold text-[#E6EEF6]">
              {EN.trafficView.title}
            </h1>
            <TacticalBadge
              label={
                brokerConnected
                  ? EN.trafficView.brokerConnectedBadge
                  : effectiveBroker === "accessDenied"
                    ? EN.trafficView.brokerDeniedBadge
                    : EN.trafficView.brokerDisconnectedBadge
              }
              tone={
                brokerConnected
                  ? "green"
                  : effectiveBroker === "accessDenied"
                    ? "crimson"
                    : "amber"
              }
            />
            <TacticalBadge
              label={
                snapshot?.geoipDbLoaded && snapshot.geoipDbFilename !== null
                  ? `${EN.trafficView.geoipLoadedPrefix} ${snapshot.geoipDbFilename}`
                  : EN.trafficView.geoipNotLoadedBadge
              }
              tone={snapshot?.geoipDbLoaded ? "cyan" : "neutral"}
            />
          </div>
          <p className="mt-0.5 text-[12px] text-[#8FA3B8]">
            {EN.trafficView.subtitle}
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void loadSnapshot()}
            className="border border-[#1E2A35] bg-[#11171D] px-3 py-1.5 text-[12px] text-[#C8D6E5] transition-colors hover:border-[#00E5FF] hover:text-[#00E5FF] focus:outline-none"
          >
            {EN.trafficView.refreshButton}
          </button>
          <button
            type="button"
            disabled={reconnecting}
            onClick={() => void handleReconnectBroker()}
            className="border border-[#00E5FF]/60 bg-[#00E5FF]/15 px-3 py-1.5 font-hud text-[12px] font-semibold text-[#00E5FF] transition-colors hover:bg-[#00E5FF]/25 disabled:opacity-50"
          >
            {reconnecting
              ? EN.trafficView.reconnectingButton
              : EN.trafficView.reconnectButton}
          </button>
        </div>
      </div>

      {!brokerConnected ? (
        <div className="border border-[#FFB000]/45 bg-[#FFB000]/10 px-4 py-3">
          <div className="font-hud text-[13px] font-semibold text-[#FFB000]">
            {EN.trafficView.brokerOfflineBannerTitle}
          </div>
          <p className="mt-1 text-[12px] leading-relaxed text-[#D8E2EC]">
            {EN.trafficView.brokerOfflineBannerBody}
          </p>
        </div>
      ) : null}

      {snapshot !== null && !snapshot.geoipDbLoaded ? (
        <div className="border border-[#1E2A35] bg-[#0C1014] px-3.5 py-2 text-[11px] text-[#8FA3B8]">
          {EN.trafficView.geoipHintPrefix}{" "}
          <span className="font-mono-tech text-[#00E5FF]">
            {snapshot.geoipDirectoryHint}
          </span>
        </div>
      ) : null}

      {errorBanner !== null ? (
        <div className="border border-[#FF2A4B]/55 bg-[#FF2A4B]/10 px-3.5 py-2 text-[12px] text-[#FF2A4B]">
          {errorBanner}
        </div>
      ) : null}

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <div className="border border-[#1E2A35] bg-[#0C1014] px-3.5 py-2.5">
          <div className="text-[11px] text-[#7B90A4]">
            {EN.trafficView.metrics.activeApps}
          </div>
          <div className="mt-1 font-mono-tech text-[18px] font-semibold text-[#E6EEF6]">
            {snapshot?.apps.length ?? 0}
          </div>
        </div>
        <div className="border border-[#1E2A35] bg-[#0C1014] px-3.5 py-2.5">
          <div className="text-[11px] text-[#7B90A4]">
            {EN.trafficView.metrics.openSockets}
          </div>
          <div className="mt-1 font-mono-tech text-[18px] font-semibold text-[#00E5FF]">
            {snapshot?.activeSocketCount ?? 0}
          </div>
        </div>
        <div className="border border-[#1E2A35] bg-[#0C1014] px-3.5 py-2.5">
          <div className="text-[11px] text-[#7B90A4]">
            {EN.trafficView.metrics.downloadRate}
          </div>
          <div className="mt-1 font-mono-tech text-[18px] font-semibold text-[#10B981]">
            {snapshot?.etwActive
              ? formatBitrate(snapshot.totalRxBps)
              : EN.trafficView.metrics.etwInactiveValue}
          </div>
        </div>
        <div className="border border-[#1E2A35] bg-[#0C1014] px-3.5 py-2.5">
          <div className="text-[11px] text-[#7B90A4]">
            {EN.trafficView.metrics.uploadRate}
          </div>
          <div className="mt-1 font-mono-tech text-[18px] font-semibold text-[#00E5FF]">
            {snapshot?.etwActive
              ? formatBitrate(snapshot.totalTxBps)
              : EN.trafficView.metrics.etwInactiveValue}
          </div>
        </div>
      </div>

      <CornerFramePanel className="p-4">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E2A35] pb-2.5">
          <div className="flex items-center gap-2">
            <h2 className="font-hud text-[14px] font-semibold text-[#E6EEF6]">
              {EN.trafficView.managedRulesTitle}
            </h2>
            <TacticalBadge
              label={String(snapshot?.managedRules.length ?? 0)}
              tone={
                (snapshot?.managedRules.length ?? 0) > 0 ? "crimson" : "neutral"
              }
            />
          </div>
          {(snapshot?.managedRules.length ?? 0) > 0 ? (
            <button
              type="button"
              disabled={clearingAll}
              onClick={handleClearAllRules}
              className="border border-[#FF2A4B] bg-[#FF2A4B]/15 px-3 py-1 font-hud text-[11px] font-semibold text-[#FF2A4B] transition-colors hover:bg-[#FF2A4B]/25 disabled:opacity-50"
            >
              {clearingAll
                ? EN.trafficView.clearingAllRulesButton
                : EN.trafficView.clearAllRulesButton}
            </button>
          ) : null}
        </div>

        {snapshot === null || snapshot.managedRules.length === 0 ? (
          <p className="mt-2.5 text-[12px] text-[#8FA3B8]">
            {EN.trafficView.managedRulesEmpty}
          </p>
        ) : (
          <div className="mt-3 divide-y divide-[#1E2A35] border border-[#1E2A35] bg-[#11171D]">
            {snapshot.managedRules.map((rule) => (
              <div
                key={rule.ruleId}
                className="flex flex-wrap items-center justify-between gap-3 px-3 py-2"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="font-hud text-[13px] font-semibold text-[#E6EEF6]">
                      {rule.processName}
                    </span>
                    <TacticalBadge
                      label={EN.trafficView.badges.blocked}
                      tone="crimson"
                    />
                  </div>
                  <div className="truncate font-mono-tech text-[10px] text-[#7B90A4]">
                    {rule.executablePath}
                  </div>
                </div>
                <button
                  type="button"
                  disabled={busyRowKey === rule.ruleId}
                  onClick={() =>
                    handleUnblockRule(
                      rule.ruleId,
                      rule.ruleId,
                      rule.processName,
                    )
                  }
                  className="border border-[#00E5FF]/60 bg-[#00E5FF]/10 px-2.5 py-1 font-hud text-[11px] font-medium text-[#00E5FF] transition-colors hover:bg-[#00E5FF]/20 disabled:opacity-50"
                >
                  {busyRowKey === rule.ruleId
                    ? EN.trafficView.buttons.unblockingApp
                    : EN.trafficView.buttons.unblockApp}
                </button>
              </div>
            ))}
          </div>
        )}
      </CornerFramePanel>

      <CornerFramePanel className="p-4">
        <div className="flex flex-wrap items-center justify-between gap-3 pb-3">
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder={EN.trafficView.searchPlaceholder}
            className="w-full max-w-[420px] border border-[#1E2A35] bg-[#11171D] px-3 py-1.5 text-[12px] text-[#E6EEF6] placeholder-[#526577] focus:border-[#00E5FF] focus:outline-none"
          />

          <div className="flex items-center gap-1.5">
            {(
              [
                ["all", EN.trafficView.filterAll],
                ["external", EN.trafficView.filterExternal],
                ["blocked", EN.trafficView.filterBlocked],
              ] as const
            ).map(([mode, label]) => (
              <button
                key={mode}
                type="button"
                onClick={() => setFilterMode(mode)}
                className={`border px-2.5 py-1 text-[11px] transition-colors focus:outline-none ${
                  filterMode === mode
                    ? "border-[#00E5FF] bg-[#00E5FF]/15 text-[#00E5FF]"
                    : "border-[#1E2A35] bg-[#11171D] text-[#8FA3B8] hover:text-[#D8E2EC]"
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="hud-scrollbar overflow-x-auto border border-[#1E2A35] bg-[#06080A]">
          <table className="w-full border-collapse text-left text-[12px]">
            <thead>
              <tr className="border-b border-[#1E2A35] bg-[#11171D] font-hud text-[11px] uppercase tracking-[0.06em] text-[#8FA3B8]">
                <th className="px-3 py-2">{EN.trafficView.columns.process}</th>
                <th className="px-3 py-2">{EN.trafficView.columns.pid}</th>
                <th className="px-3 py-2">{EN.trafficView.columns.sockets}</th>
                <th className="px-3 py-2">{EN.trafficView.columns.scopes}</th>
                <th className="px-3 py-2">{EN.trafficView.columns.rates}</th>
                <th className="px-3 py-2 text-right">
                  {EN.trafficView.columns.firewall}
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E2A35]">
              {filteredApps.length === 0 ? (
                <tr>
                  <td
                    colSpan={6}
                    className="px-4 py-6 text-center text-[12px] text-[#7B90A4]"
                  >
                    {EN.trafficView.emptyTable}
                  </td>
                </tr>
              ) : (
                filteredApps.map((row) => {
                  const isExpanded = expandedRowKey === row.rowKey;
                  const scopes = collectRowScopeBadges(row);
                  const rowBusy = busyRowKey === row.rowKey;

                  return (
                    <Fragment key={row.rowKey}>
                      <tr className="bg-[#0C1014] hover:bg-[#11171D]">
                        <td className="max-w-[320px] px-3 py-2.5">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-hud text-[13px] font-semibold text-[#E6EEF6]">
                              {row.processName}
                            </span>
                            {row.isProtectedSystemApp ? (
                              <TacticalBadge
                                label={EN.trafficView.badges.protectedSystem}
                                tone="neutral"
                              />
                            ) : null}
                            {row.isBlockedByAegis ? (
                              <TacticalBadge
                                label={EN.trafficView.badges.blocked}
                                tone="crimson"
                              />
                            ) : null}
                          </div>
                          <div className="mt-0.5 truncate font-mono-tech text-[10px] text-[#6E8296]">
                            {row.executablePath ??
                              EN.trafficView.badges.pathUnavailable}
                          </div>
                        </td>

                        <td className="px-3 py-2.5 font-mono-tech text-[11px] text-[#C8D6E5]">
                          {row.pid}
                        </td>

                        <td className="px-3 py-2.5">
                          <div className="flex items-center gap-2">
                            <span className="font-mono-tech text-[11px] text-[#00E5FF]">
                              TCP:{row.tcpSocketCount} · UDP:{row.udpSocketCount}
                            </span>
                            {row.connections.length > 0 ? (
                              <button
                                type="button"
                                onClick={() =>
                                  setExpandedRowKey(
                                    isExpanded ? null : row.rowKey,
                                  )
                                }
                                className="border border-[#1E2A35] bg-[#11171D] px-2 py-0.5 text-[10px] text-[#8FA3B8] hover:border-[#00E5FF] hover:text-[#00E5FF] focus:outline-none"
                              >
                                {isExpanded
                                  ? EN.trafficView.buttons.hideSockets
                                  : EN.trafficView.buttons.expandSockets}
                              </button>
                            ) : null}
                          </div>
                        </td>

                        <td className="px-3 py-2.5">
                          {scopes.length === 0 ? (
                            <span className="text-[11px] text-[#5D7285]">
                              —
                            </span>
                          ) : (
                            <div className="flex flex-wrap gap-1">
                              {scopes.map((badge) => (
                                <TacticalBadge
                                  key={badge.key}
                                  label={badge.label}
                                  tone={badge.tone}
                                />
                              ))}
                            </div>
                          )}
                        </td>

                        <td className="px-3 py-2.5 font-mono-tech text-[11px]">
                          {snapshot?.etwActive ? (
                            <div>
                              <div className="text-[#10B981]">
                                ↓ {formatBitrate(row.rxBps)} · ↑{" "}
                                {formatBitrate(row.txBps)}
                              </div>
                              <div className="text-[10px] text-[#6E8296]">
                                {formatByteTotal(row.rxBytes)}{" "}
                                {EN.shellControls.slashSeparator}{" "}
                                {formatByteTotal(row.txBytes)}
                              </div>
                            </div>
                          ) : (
                            <span className="text-[#5D7285]">
                              {EN.trafficView.metrics.etwInactiveValue}
                            </span>
                          )}
                        </td>

                        <td className="px-3 py-2.5 text-right">
                          {row.isProtectedSystemApp ||
                          row.executablePath === null ? (
                            <span className="inline-block border border-[#1E2A35] bg-[#06080A] px-2.5 py-1 font-mono-tech text-[10px] text-[#5D7285]">
                              {EN.trafficView.buttons.protectedDisabled}
                            </span>
                          ) : row.isBlockedByAegis &&
                            row.blockedRuleId !== null ? (
                            <button
                              type="button"
                              disabled={rowBusy}
                              onClick={() =>
                                handleUnblockRule(
                                  row.blockedRuleId ?? "",
                                  row.rowKey,
                                  row.processName,
                                )
                              }
                              className="border border-[#00E5FF] bg-[#00E5FF]/15 px-2.5 py-1 font-hud text-[11px] font-semibold text-[#00E5FF] transition-colors hover:bg-[#00E5FF]/25 disabled:opacity-50"
                            >
                              {rowBusy
                                ? EN.trafficView.buttons.unblockingApp
                                : EN.trafficView.buttons.unblockApp}
                            </button>
                          ) : (
                            <button
                              type="button"
                              disabled={rowBusy}
                              onClick={() => handleBlockApp(row)}
                              className="border border-[#FF2A4B]/70 bg-[#FF2A4B]/10 px-2.5 py-1 font-hud text-[11px] font-medium text-[#FF2A4B] transition-colors hover:bg-[#FF2A4B]/25 disabled:opacity-50"
                            >
                              {rowBusy
                                ? EN.trafficView.buttons.blockingApp
                                : EN.trafficView.buttons.blockApp}
                            </button>
                          )}
                        </td>
                      </tr>

                      {isExpanded ? (
                        <tr className="bg-[#06080A]">
                          <td colSpan={6} className="px-4 py-3">
                            <div className="mb-1.5 font-hud text-[11px] font-semibold text-[#9FB1C4]">
                              {EN.trafficView.connectionsHeader}
                            </div>
                            <div className="divide-y divide-[#1E2A35] border border-[#1E2A35] bg-[#0C1014]">
                              <div className="grid grid-cols-12 px-3 py-1.5 font-hud text-[10px] uppercase text-[#7B90A4]">
                                <span className="col-span-1">
                                  {EN.trafficView.connectionColumns.protocol}
                                </span>
                                <span className="col-span-3">
                                  {EN.trafficView.connectionColumns.local}
                                </span>
                                <span className="col-span-3">
                                  {EN.trafficView.connectionColumns.remote}
                                </span>
                                <span className="col-span-2">
                                  {EN.trafficView.connectionColumns.state}
                                </span>
                                <span className="col-span-3">
                                  {EN.trafficView.connectionColumns.geoip}
                                </span>
                              </div>
                              {row.connections.map((conn, idx) => (
                                <div
                                  key={`${row.rowKey}_c_${idx}`}
                                  className="grid grid-cols-12 items-center px-3 py-1.5 font-mono-tech text-[11px]"
                                >
                                  <span className="col-span-1 text-[#00E5FF]">
                                    {conn.protocol}
                                  </span>
                                  <span className="col-span-3 text-[#C8D6E5]">
                                    {conn.localIpv4}:{conn.localPort}
                                  </span>
                                  <span className="col-span-3 text-[#E6EEF6]">
                                    {conn.remotePort > 0
                                      ? `${conn.remoteIpv4}:${conn.remotePort}`
                                      : conn.remoteIpv4}
                                  </span>
                                  <span className="col-span-2 text-[10px] text-[#8FA3B8]">
                                    {conn.tcpState}
                                  </span>
                                  <span className="col-span-3 truncate text-[11px] text-[#9FB1C4]">
                                    {conn.geo.countryCode !== null
                                      ? `${conn.geo.countryCode} · ${conn.geo.countryName}`
                                      : conn.geo.countryName}
                                    {conn.geo.asnLabel !== null
                                      ? ` (${conn.geo.asnLabel})`
                                      : ""}
                                  </span>
                                </div>
                              ))}
                            </div>
                          </td>
                        </tr>
                      ) : null}
                    </Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </CornerFramePanel>

      <StepUpModal
        isOpen={pendingStepUp !== null}
        title={
          pendingStepUp?.kind === "block"
            ? EN.stepUpModal.blockAppTitle
            : pendingStepUp?.kind === "unblock"
              ? EN.stepUpModal.unblockAppTitle
              : EN.stepUpModal.clearFirewallTitle
        }
        description={
          pendingStepUp?.kind === "block"
            ? `${EN.stepUpModal.blockAppDescriptionPrefix} ${pendingStepUp.processName} (${pendingStepUp.executablePath}).`
            : pendingStepUp?.kind === "unblock"
              ? `${EN.stepUpModal.unblockAppDescriptionPrefix} ${pendingStepUp.processLabel}.`
              : EN.stepUpModal.clearFirewallDescription
        }
        tone={
          pendingStepUp?.kind === "unblock" ? "cyan" : "crimson"
        }
        windowsHelloAvailable={
          bootstrap.sessionStatus.windowsHello === "available"
        }
        isSubmitting={stepUpBusy}
        error={stepUpError}
        onConfirm={(cred) => {
          void handleConfirmStepUp(cred);
        }}
        onCancel={() => {
          setPendingStepUp(null);
          setStepUpError(null);
        }}
      />
    </div>
  );
}
