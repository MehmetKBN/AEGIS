import {
  useCallback,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import {
  CornerFramePanel,
  TacticalBadge,
} from "../../components/TacticalPrimitives";
import {
  cancelTraceroute,
  exportDevicesCsv,
  exportIspReport,
  getIspStatus,
  listIspIncidents,
  runDnsBenchmark,
  runTraceroute,
  sendWakeOnLan,
  startIspMonitor,
  stopIspMonitor,
  type BootstrapStateResponse,
  type DiscoveredDeviceRecord,
  type DnsBenchmarkResponse,
  type ExportFileResponse,
  type ExportFormat,
  type IspMonitorStatusSnapshot,
  type IspOutageIncidentRecord,
  type SendWakeOnLanResponse,
  type TracerouteResponse,
} from "../../lib/ipc";
import { EN } from "../../locales/en";
import type { EventSeverity } from "../../types/navigation";

interface ToolsViewProps {
  readonly bootstrap: BootstrapStateResponse;
  readonly devices: readonly DiscoveredDeviceRecord[];
  readonly onAppendEvent: (severity: EventSeverity, message: string) => void;
}

export function ToolsView({
  bootstrap,
  devices,
  onAppendEvent,
}: ToolsViewProps): ReactNode {
  const isTrustedHome = bootstrap.trustPosture === "trustedHome";
  const gatewayIp =
    bootstrap.liveNetwork?.gatewayIpv4 ?? "192.168.1.1";

  const [ispStatus, setIspStatus] = useState<IspMonitorStatusSnapshot | null>(
    null,
  );
  const [ispIncidents, setIspIncidents] = useState<
    readonly IspOutageIncidentRecord[]
  >([]);
  const [isTogglingIsp, setIsTogglingIsp] = useState<boolean>(false);

  const [maskSensitiveData, setMaskSensitiveData] = useState<boolean>(true);
  const [isExporting, setIsExporting] = useState<boolean>(false);
  const [lastExportResult, setLastExportResult] =
    useState<ExportFileResponse | null>(null);

  const [selectedWolDeviceId, setSelectedWolDeviceId] =
    useState<string>("custom");
  const [customWolMac, setCustomWolMac] = useState<string>("");
  const [isSendingWol, setIsSendingWol] = useState<boolean>(false);
  const [wolResult, setWolResult] = useState<SendWakeOnLanResponse | null>(
    null,
  );

  const [tracerouteTarget, setTracerouteTarget] = useState<string>("1.1.1.1");
  const [isTracing, setIsTracing] = useState<boolean>(false);
  const [tracerouteResult, setTracerouteResult] =
    useState<TracerouteResponse | null>(null);

  const [isBenchmarkingDns, setIsBenchmarkingDns] = useState<boolean>(false);
  const [dnsResult, setDnsResult] = useState<DnsBenchmarkResponse | null>(null);
  const [inlineError, setInlineError] = useState<string | null>(null);

  const refreshIspData = useCallback(async () => {
    const [statusRes, incRes] = await Promise.all([
      getIspStatus(),
      listIspIncidents(),
    ]);
    if (statusRes.ok) {
      setIspStatus(statusRes.data);
    }
    if (incRes.ok) {
      setIspIncidents(incRes.data);
    }
  }, []);

  useEffect(() => {
    void refreshIspData();
  }, [refreshIspData]);

  useEffect(() => {
    if (!ispStatus?.isRunning) {
      return;
    }
    const timer = window.setInterval(() => {
      void refreshIspData();
    }, 5_000);
    return () => {
      window.clearInterval(timer);
    };
  }, [ispStatus?.isRunning, refreshIspData]);

  const wakeableDevices = useMemo(
    () => devices.filter((d) => !d.isThisHost && !d.isGateway),
    [devices],
  );

  const handleToggleIspMonitor = async () => {
    setInlineError(null);
    setIsTogglingIsp(true);
    if (ispStatus?.isRunning) {
      const res = await stopIspMonitor();
      setIsTogglingIsp(false);
      if (res.ok) {
        setIspStatus(res.data);
        onAppendEvent("amber", EN.bottomStrip.events.ispMonitorStopped);
      } else {
        setInlineError(EN.ipc.errors[res.error.messageKey]);
      }
    } else {
      const res = await startIspMonitor();
      setIsTogglingIsp(false);
      if (res.ok) {
        setIspStatus(res.data);
        onAppendEvent("cyan", EN.bottomStrip.events.ispMonitorStarted);
        const incRes = await listIspIncidents();
        if (incRes.ok) {
          setIspIncidents(incRes.data);
        }
      } else {
        setInlineError(EN.ipc.errors[res.error.messageKey]);
      }
    }
  };

  const handleExportIsp = async (format: ExportFormat) => {
    setInlineError(null);
    setIsExporting(true);
    const res = await exportIspReport(format, maskSensitiveData);
    setIsExporting(false);
    if (res.ok) {
      setLastExportResult(res.data);
      onAppendEvent(
        "green",
        `${EN.bottomStrip.events.exportCompleted} (${res.data.filename})`,
      );
    } else {
      setInlineError(EN.ipc.errors[res.error.messageKey]);
    }
  };

  const handleExportDevices = async () => {
    setInlineError(null);
    setIsExporting(true);
    const res = await exportDevicesCsv(maskSensitiveData);
    setIsExporting(false);
    if (res.ok) {
      setLastExportResult(res.data);
      onAppendEvent(
        "green",
        `${EN.bottomStrip.events.exportCompleted} (${res.data.filename})`,
      );
    } else {
      setInlineError(EN.ipc.errors[res.error.messageKey]);
    }
  };

  const handleSelectWolDevice = (deviceId: string) => {
    setSelectedWolDeviceId(deviceId);
    setWolResult(null);
    if (deviceId === "custom") {
      return;
    }
    const found = wakeableDevices.find((d) => d.id === deviceId);
    if (found !== undefined) {
      setCustomWolMac(found.macAddress);
    }
  };

  const handleSendWol = async () => {
    setInlineError(null);
    setWolResult(null);
    setIsSendingWol(true);
    const chosenDevice = wakeableDevices.find(
      (d) => d.id === selectedWolDeviceId,
    );
    const res = await sendWakeOnLan(customWolMac, chosenDevice?.displayName);
    setIsSendingWol(false);
    if (res.ok) {
      setWolResult(res.data);
      onAppendEvent("cyan", EN.bottomStrip.events.wakeOnLanSent);
    } else {
      setInlineError(EN.ipc.errors[res.error.messageKey]);
    }
  };

  const handleRunTraceroute = async () => {
    setInlineError(null);
    setIsTracing(true);
    const res = await runTraceroute(tracerouteTarget);
    setIsTracing(false);
    if (res.ok) {
      setTracerouteResult(res.data);
      onAppendEvent("cyan", EN.bottomStrip.events.tracerouteCompleted);
    } else {
      setInlineError(EN.ipc.errors[res.error.messageKey]);
    }
  };

  const handleCancelTraceroute = async () => {
    await cancelTraceroute();
    setIsTracing(false);
  };

  const handleRunDnsBenchmark = async () => {
    setInlineError(null);
    setIsBenchmarkingDns(true);
    const res = await runDnsBenchmark();
    setIsBenchmarkingDns(false);
    if (res.ok) {
      setDnsResult(res.data);
      onAppendEvent("cyan", EN.bottomStrip.events.dnsBenchmarkCompleted);
    } else {
      setInlineError(EN.ipc.errors[res.error.messageKey]);
    }
  };

  const maxTracerouteLatency = useMemo(() => {
    if (tracerouteResult === null) {
      return 100;
    }
    let highest = 20;
    for (const hop of tracerouteResult.hops) {
      if (hop.latencyMs !== null && hop.latencyMs > highest) {
        highest = hop.latencyMs;
      }
    }
    return highest;
  }, [tracerouteResult]);

  return (
    <div className="flex flex-col gap-4 p-4">
      <CornerFramePanel className="bg-[#0C1014] p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="font-hud text-[17px] font-semibold text-[#E6EEF6]">
              {EN.toolsView.title}
            </h1>
            <p className="text-[12px] text-[#8FA3B8]">
              {EN.toolsView.subtitle}
            </p>
          </div>
          <TacticalBadge
            label={
              isTrustedHome
                ? EN.topBar.posture.trustedHome
                : EN.topBar.posture.passiveSandbox
            }
            tone={isTrustedHome ? "green" : "amber"}
          />
        </div>
        {inlineError !== null ? (
          <div className="mt-3 border border-[#FF2A4B]/60 bg-[#FF2A4B]/10 px-3 py-2 text-[12px] text-[#FF8A9B]">
            {inlineError}
          </div>
        ) : null}
      </CornerFramePanel>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <CornerFramePanel className="flex flex-col justify-between bg-[#0C1014] p-4 xl:col-span-7">
          <div>
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E2A35] pb-3">
              <div>
                <h2 className="font-hud text-[14px] font-semibold text-[#E6EEF6]">
                  {EN.toolsView.ispCardTitle}
                </h2>
                <p className="mt-0.5 text-[11px] text-[#8FA3B8]">
                  {EN.toolsView.ispSubtitle}
                </p>
              </div>
              <div className="flex items-center gap-2">
                <TacticalBadge
                  label={
                    ispStatus?.isRunning
                      ? EN.toolsView.ispRunningBadge
                      : EN.toolsView.ispPausedBadge
                  }
                  tone={ispStatus?.isRunning ? "green" : "neutral"}
                />
                <button
                  type="button"
                  disabled={
                    isTogglingIsp ||
                    (!isTrustedHome && !Boolean(ispStatus?.isRunning))
                  }
                  onClick={() => {
                    void handleToggleIspMonitor();
                  }}
                  className={`border px-3 py-1 font-hud text-[12px] font-semibold transition-colors disabled:opacity-45 ${
                    ispStatus?.isRunning
                      ? "border-[#FFB000] bg-[#FFB000]/15 text-[#FFB000] hover:bg-[#FFB000]/25"
                      : "border-[#00E5FF] bg-[#00E5FF]/15 text-[#00E5FF] hover:bg-[#00E5FF]/25"
                  }`}
                >
                  {isTogglingIsp
                    ? EN.toolsView.ispStartingButton
                    : ispStatus?.isRunning
                      ? EN.toolsView.ispStopButton
                      : EN.toolsView.ispStartButton}
                </button>
              </div>
            </div>

            {!isTrustedHome ? (
              <div className="mt-3 border border-[#FFB000]/40 bg-[#FFB000]/10 p-2.5 text-[12px] text-[#FFD166]">
                {EN.toolsView.ispSandboxHint}
              </div>
            ) : null}

            <div className="mt-3 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
              <div className="border border-[#1E2A35] bg-[#06080A] p-2.5">
                <div className="text-[11px] text-[#7B90A4]">
                  {EN.toolsView.ispMetrics.gatewayLatency}
                </div>
                <div className="mt-1 font-mono-tech text-[15px] font-semibold text-[#00E5FF]">
                  {ispStatus?.gatewayLatencyMs !== null &&
                  ispStatus?.gatewayLatencyMs !== undefined
                    ? `${ispStatus.gatewayLatencyMs}${EN.toolsView.ispMetrics.msUnit}`
                    : EN.toolsView.ispMetrics.notMeasured}
                </div>
              </div>
              <div className="border border-[#1E2A35] bg-[#06080A] p-2.5">
                <div className="text-[11px] text-[#7B90A4]">
                  {EN.toolsView.ispMetrics.upstreamLatency}
                </div>
                <div className="mt-1 font-mono-tech text-[15px] font-semibold text-[#10B981]">
                  {ispStatus?.publicDnsLatencyMs !== null &&
                  ispStatus?.publicDnsLatencyMs !== undefined
                    ? `${ispStatus.publicDnsLatencyMs}${EN.toolsView.ispMetrics.msUnit}`
                    : EN.toolsView.ispMetrics.notMeasured}
                </div>
              </div>
              <div className="border border-[#1E2A35] bg-[#06080A] p-2.5">
                <div className="text-[11px] text-[#7B90A4]">
                  {EN.toolsView.ispMetrics.jitter}
                </div>
                <div className="mt-1 font-mono-tech text-[15px] font-semibold text-[#E6EEF6]">
                  {ispStatus !== null
                    ? `${ispStatus.jitterMs}${EN.toolsView.ispMetrics.msUnit}`
                    : EN.toolsView.ispMetrics.notMeasured}
                </div>
              </div>
              <div className="border border-[#1E2A35] bg-[#06080A] p-2.5">
                <div className="text-[11px] text-[#7B90A4]">
                  {EN.toolsView.ispMetrics.packetLoss}
                </div>
                <div
                  className={`mt-1 font-mono-tech text-[15px] font-semibold ${
                    (ispStatus?.rollingPacketLossPercent ?? 0) >= 15
                      ? "text-[#FF2A4B]"
                      : (ispStatus?.rollingPacketLossPercent ?? 0) > 0
                        ? "text-[#FFB000]"
                        : "text-[#10B981]"
                  }`}
                >
                  {ispStatus !== null
                    ? `${ispStatus.rollingPacketLossPercent}${EN.toolsView.ispMetrics.percentUnit}`
                    : EN.toolsView.ispMetrics.notMeasured}
                </div>
              </div>
            </div>

            <div className="mt-4">
              <h3 className="font-hud text-[12px] font-semibold text-[#D8E2EC]">
                {EN.toolsView.ispIncidentsTitle}
              </h3>
              {ispIncidents.length === 0 ? (
                <div className="mt-2 border border-[#1E2A35] bg-[#06080A] p-3 text-[12px] text-[#7B90A4]">
                  {EN.toolsView.ispIncidentsEmpty}
                </div>
              ) : (
                <div className="hud-scrollbar mt-2 max-h-[180px] overflow-y-auto border border-[#1E2A35] bg-[#06080A]">
                  <table className="w-full border-collapse text-left text-[11px]">
                    <thead>
                      <tr className="border-b border-[#1E2A35] bg-[#11171D] font-hud text-[#8FA3B8]">
                        <th className="px-2.5 py-1.5">
                          {EN.toolsView.ispIncidentColumns.startedAt}
                        </th>
                        <th className="px-2.5 py-1.5">
                          {EN.toolsView.ispIncidentColumns.duration}
                        </th>
                        <th className="px-2.5 py-1.5">
                          {EN.toolsView.ispIncidentColumns.peakLoss}
                        </th>
                        <th className="px-2.5 py-1.5">
                          {EN.toolsView.ispIncidentColumns.faultScope}
                        </th>
                        <th className="px-2.5 py-1.5">
                          {EN.toolsView.ispIncidentColumns.summary}
                        </th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1E2A35]">
                      {ispIncidents.map((inc) => (
                        <tr key={inc.id} className="hover:bg-[#11171D]/60">
                          <td className="px-2.5 py-1.5 font-mono-tech text-[#C8D6E5]">
                            {inc.startedAtUtc.replace("T", " ").slice(0, 19)}
                          </td>
                          <td className="px-2.5 py-1.5 font-mono-tech text-[#8FA3B8]">
                            {inc.endedAtUtc === null
                              ? EN.toolsView.ispOngoingBadge
                              : `${inc.durationSeconds}${EN.toolsView.ispSecondsSuffix}`}
                          </td>
                          <td className="px-2.5 py-1.5 font-mono-tech text-[#FFB000]">
                            {inc.peakLossPercent}%
                          </td>
                          <td className="px-2.5 py-1.5 font-semibold text-[#E6EEF6]">
                            {inc.faultScope}
                          </td>
                          <td className="px-2.5 py-1.5 text-[#8FA3B8]">
                            {inc.summary}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>
        </CornerFramePanel>

        <div className="flex flex-col gap-4 xl:col-span-5">
          <CornerFramePanel className="bg-[#0C1014] p-4">
            <div className="flex items-center justify-between border-b border-[#1E2A35] pb-2.5">
              <div>
                <h2 className="font-hud text-[14px] font-semibold text-[#E6EEF6]">
                  {EN.toolsView.exportCardTitle}
                </h2>
                <p className="mt-0.5 text-[11px] text-[#8FA3B8]">
                  {EN.toolsView.exportSubtitle}
                </p>
              </div>
              <TacticalBadge
                label={
                  maskSensitiveData
                    ? EN.toolsView.maskBadgeOn
                    : EN.toolsView.maskBadgeOff
                }
                tone={maskSensitiveData ? "green" : "amber"}
              />
            </div>

            <label className="mt-3 flex cursor-pointer items-center gap-2.5 border border-[#1E2A35] bg-[#06080A] px-3 py-2 text-[12px] text-[#D8E2EC]">
              <input
                type="checkbox"
                checked={maskSensitiveData}
                onChange={(e) => setMaskSensitiveData(e.target.checked)}
                className="h-3.5 w-3.5 accent-[#00E5FF]"
              />
              <span>{EN.toolsView.maskToggleLabel}</span>
            </label>

            <div className="mt-3 flex flex-wrap gap-2">
              <button
                type="button"
                disabled={isExporting}
                onClick={() => {
                  void handleExportIsp("pdf");
                }}
                className="border border-[#00E5FF] bg-[#00E5FF]/15 px-3 py-1.5 font-hud text-[11px] font-semibold text-[#00E5FF] hover:bg-[#00E5FF]/25 disabled:opacity-50"
              >
                {isExporting
                  ? EN.toolsView.exportingButton
                  : EN.toolsView.exportIspPdfButton}
              </button>
              <button
                type="button"
                disabled={isExporting}
                onClick={() => {
                  void handleExportIsp("csv");
                }}
                className="border border-[#1E2A35] bg-[#11171D] px-3 py-1.5 font-hud text-[11px] font-semibold text-[#E6EEF6] hover:border-[#00E5FF] disabled:opacity-50"
              >
                {EN.toolsView.exportIspCsvButton}
              </button>
              <button
                type="button"
                disabled={isExporting}
                onClick={() => {
                  void handleExportDevices();
                }}
                className="border border-[#1E2A35] bg-[#11171D] px-3 py-1.5 font-hud text-[11px] font-semibold text-[#E6EEF6] hover:border-[#00E5FF] disabled:opacity-50"
              >
                {EN.toolsView.exportDevicesCsvButton}
              </button>
            </div>

            {lastExportResult !== null ? (
              <div className="mt-3 border border-[#10B981]/50 bg-[#10B981]/10 p-2.5 font-mono-tech text-[11px] text-[#A7F3D0]">
                <div>
                  {EN.toolsView.exportSuccessPrefix} {lastExportResult.filename}{" "}
                  ({lastExportResult.byteLength} B)
                </div>
                <div className="mt-0.5 truncate text-[10px] text-[#6EE7B7]">
                  {EN.toolsView.exportDirectoryPrefix}{" "}
                  {lastExportResult.directoryHint}
                </div>
              </div>
            ) : null}
          </CornerFramePanel>

          <CornerFramePanel className="bg-[#0C1014] p-4">
            <div className="border-b border-[#1E2A35] pb-2.5">
              <h2 className="font-hud text-[14px] font-semibold text-[#E6EEF6]">
                {EN.toolsView.wolCardTitle}
              </h2>
              <p className="mt-0.5 text-[11px] text-[#8FA3B8]">
                {EN.toolsView.wolSubtitle}
              </p>
            </div>

            {!isTrustedHome ? (
              <div className="mt-3 border border-[#FFB000]/40 bg-[#FFB000]/10 p-3 text-[12px] text-[#FFD166]">
                {EN.toolsView.wolSandboxHint}
              </div>
            ) : (
              <div className="mt-3 flex flex-col gap-2.5">
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <div>
                    <label className="block text-[11px] text-[#8FA3B8]">
                      {EN.toolsView.wolSelectDeviceLabel}
                    </label>
                    <select
                      value={selectedWolDeviceId}
                      onChange={(e) => handleSelectWolDevice(e.target.value)}
                      className="mt-1 w-full border border-[#1E2A35] bg-[#06080A] px-2.5 py-1.5 text-[12px] text-[#E6EEF6] focus:border-[#00E5FF] focus:outline-none"
                    >
                      <option value="custom">
                        {EN.toolsView.wolCustomMacOption}
                      </option>
                      {wakeableDevices.map((dev) => (
                        <option key={dev.id} value={dev.id}>
                          {dev.displayName} ({dev.macAddress})
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label className="block text-[11px] text-[#8FA3B8]">
                      {EN.toolsView.wolMacInputLabel}
                    </label>
                    <input
                      type="text"
                      value={customWolMac}
                      onChange={(e) => setCustomWolMac(e.target.value)}
                      placeholder={EN.toolsView.wolMacPlaceholder}
                      className="mt-1 w-full border border-[#1E2A35] bg-[#06080A] px-2.5 py-1.5 font-mono-tech text-[12px] text-[#E6EEF6] focus:border-[#00E5FF] focus:outline-none"
                    />
                  </div>
                </div>

                <div className="flex items-center justify-between gap-2">
                  <button
                    type="button"
                    disabled={isSendingWol || customWolMac.trim().length < 11}
                    onClick={() => {
                      void handleSendWol();
                    }}
                    className="border border-[#00E5FF] bg-[#00E5FF]/15 px-3 py-1.5 font-hud text-[11px] font-semibold text-[#00E5FF] hover:bg-[#00E5FF]/25 disabled:opacity-50"
                  >
                    {isSendingWol
                      ? EN.toolsView.wolSendingButton
                      : EN.toolsView.wolSendButton}
                  </button>
                  {wolResult !== null ? (
                    <span className="font-mono-tech text-[11px] text-[#10B981]">
                      {EN.toolsView.wolSentPrefix} {wolResult.macAddress}{" "}
                      {EN.toolsView.wolViaBroadcastPrefix}{" "}
                      {wolResult.directedBroadcastIpv4}:9
                    </span>
                  ) : null}
                </div>
              </div>
            )}
          </CornerFramePanel>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <CornerFramePanel className="bg-[#0C1014] p-4 xl:col-span-7">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E2A35] pb-3">
            <div>
              <h2 className="font-hud text-[14px] font-semibold text-[#E6EEF6]">
                {EN.toolsView.tracerouteCardTitle}
              </h2>
              <p className="mt-0.5 text-[11px] text-[#8FA3B8]">
                {EN.toolsView.tracerouteSubtitle}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              {EN.toolsView.traceroutePresets
                .filter((preset) => isTrustedHome || preset.value !== "gateway")
                .map((preset) => {
                  const targetVal =
                    preset.value === "gateway" ? gatewayIp : preset.value;
                  return (
                    <button
                      key={preset.label}
                      type="button"
                      onClick={() => setTracerouteTarget(targetVal)}
                      className={`border px-2 py-0.5 font-mono-tech text-[10px] ${
                        tracerouteTarget === targetVal
                          ? "border-[#00E5FF] bg-[#00E5FF]/15 text-[#00E5FF]"
                          : "border-[#1E2A35] bg-[#06080A] text-[#8FA3B8] hover:text-[#E6EEF6]"
                      }`}
                    >
                      {preset.label}
                    </button>
                  );
                })}
            </div>
          </div>

          <div className="mt-3 flex items-center gap-2">
            <input
              type="text"
              value={tracerouteTarget}
              onChange={(e) => setTracerouteTarget(e.target.value)}
              placeholder={EN.toolsView.tracerouteInputPlaceholder}
              className="flex-1 border border-[#1E2A35] bg-[#06080A] px-3 py-1.5 font-mono-tech text-[12px] text-[#E6EEF6] focus:border-[#00E5FF] focus:outline-none"
            />
            {isTracing ? (
              <button
                type="button"
                onClick={() => {
                  void handleCancelTraceroute();
                }}
                className="border border-[#FFB000] bg-[#FFB000]/15 px-3 py-1.5 font-hud text-[12px] font-semibold text-[#FFB000]"
              >
                {EN.toolsView.tracerouteCancelButton}
              </button>
            ) : (
              <button
                type="button"
                onClick={() => {
                  void handleRunTraceroute();
                }}
                className="border border-[#00E5FF] bg-[#00E5FF]/15 px-3 py-1.5 font-hud text-[12px] font-semibold text-[#00E5FF] hover:bg-[#00E5FF]/25"
              >
                {EN.toolsView.tracerouteRunButton}
              </button>
            )}
          </div>

          {tracerouteResult === null ? (
            <div className="mt-3 border border-[#1E2A35] bg-[#06080A] p-4 text-[12px] text-[#7B90A4]">
              {isTracing
                ? EN.toolsView.tracerouteRunningButton
                : EN.toolsView.tracerouteEmpty}
            </div>
          ) : (
            <div className="hud-scrollbar mt-3 max-h-[260px] overflow-y-auto border border-[#1E2A35] bg-[#06080A]">
              <table className="w-full border-collapse text-left text-[11px]">
                <thead>
                  <tr className="border-b border-[#1E2A35] bg-[#11171D] font-hud text-[#8FA3B8]">
                    <th className="px-2.5 py-1.5">
                      {EN.toolsView.tracerouteColumns.hop}
                    </th>
                    <th className="px-2.5 py-1.5">
                      {EN.toolsView.tracerouteColumns.responder}
                    </th>
                    <th className="px-2.5 py-1.5">
                      {EN.toolsView.tracerouteColumns.scope}
                    </th>
                    <th className="px-2.5 py-1.5">
                      {EN.toolsView.tracerouteColumns.latency}
                    </th>
                    <th className="px-2.5 py-1.5">
                      {EN.toolsView.tracerouteColumns.bar}
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1E2A35]">
                  {tracerouteResult.hops.map((hop) => {
                    const barWidth =
                      hop.latencyMs !== null
                        ? Math.max(
                            8,
                            Math.round(
                              (hop.latencyMs / maxTracerouteLatency) * 148,
                            ),
                          )
                        : 0;
                    return (
                      <tr key={hop.hop} className="hover:bg-[#11171D]/60">
                        <td className="px-2.5 py-1.5 font-mono-tech text-[#8FA3B8]">
                          #{hop.hop}
                        </td>
                        <td className="px-2.5 py-1.5 font-mono-tech text-[#E6EEF6]">
                          <div className="flex items-center gap-2">
                            <span>
                              {hop.timedOut
                                ? EN.toolsView.tracerouteTimeoutLabel
                                : hop.responderIpv4}
                            </span>
                            {hop.reachedTarget ? (
                              <TacticalBadge
                                label={EN.toolsView.tracerouteTargetBadge}
                                tone="green"
                              />
                            ) : null}
                          </div>
                        </td>
                        <td className="px-2.5 py-1.5 text-[#8FA3B8]">
                          {hop.geo !== null ? hop.geo.countryName : "—"}
                        </td>
                        <td className="px-2.5 py-1.5 font-mono-tech text-[#00E5FF]">
                          {hop.latencyMs !== null ? `${hop.latencyMs} ms` : "—"}
                        </td>
                        <td className="px-2.5 py-1.5">
                          <svg
                            viewBox="0 0 160 10"
                            className="h-2.5 w-36 bg-[#11171D]"
                          >
                            {barWidth > 0 ? (
                              <rect
                                x={0}
                                y={1}
                                width={barWidth}
                                height={8}
                                fill={
                                  hop.reachedTarget ? "#10B981" : "#00E5FF"
                                }
                              />
                            ) : null}
                          </svg>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </CornerFramePanel>

        <CornerFramePanel className="bg-[#0C1014] p-4 xl:col-span-5">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E2A35] pb-3">
            <div>
              <h2 className="font-hud text-[14px] font-semibold text-[#E6EEF6]">
                {EN.toolsView.dnsCardTitle}
              </h2>
              <p className="mt-0.5 text-[11px] text-[#8FA3B8]">
                {EN.toolsView.dnsSubtitle}
              </p>
            </div>
            <button
              type="button"
              disabled={isBenchmarkingDns || !isTrustedHome}
              onClick={() => {
                void handleRunDnsBenchmark();
              }}
              className="border border-[#00E5FF] bg-[#00E5FF]/15 px-3 py-1.5 font-hud text-[11px] font-semibold text-[#00E5FF] hover:bg-[#00E5FF]/25 disabled:opacity-45"
            >
              {isBenchmarkingDns
                ? EN.toolsView.dnsRunningButton
                : EN.toolsView.dnsRunButton}
            </button>
          </div>

          {!isTrustedHome ? (
            <div className="mt-3 border border-[#FFB000]/40 bg-[#FFB000]/10 p-3 text-[12px] text-[#FFD166]">
              {EN.toolsView.dnsSandboxHint}
            </div>
          ) : dnsResult === null ? (
            <div className="mt-3 border border-[#1E2A35] bg-[#06080A] p-4 text-[12px] text-[#7B90A4]">
              {isBenchmarkingDns
                ? EN.toolsView.dnsRunningButton
                : EN.toolsView.dnsEmpty}
            </div>
          ) : (
            <div className="mt-3 flex flex-col gap-3">
              {dnsResult.recommendedResolver !== null ? (
                <div className="border border-[#10B981]/50 bg-[#10B981]/10 px-3 py-2 text-[12px] text-[#A7F3D0]">
                  <span className="font-hud font-semibold">
                    {EN.toolsView.dnsRecommendedPrefix}
                  </span>{" "}
                  <span className="font-mono-tech">
                    {dnsResult.recommendedResolver}
                  </span>
                </div>
              ) : null}

              <div className="border border-[#1E2A35] bg-[#06080A]">
                <table className="w-full border-collapse text-left text-[11px]">
                  <thead>
                    <tr className="border-b border-[#1E2A35] bg-[#11171D] font-hud text-[#8FA3B8]">
                      <th className="px-2 py-1.5">
                        {EN.toolsView.dnsColumns.rank}
                      </th>
                      <th className="px-2 py-1.5">
                        {EN.toolsView.dnsColumns.resolver}
                      </th>
                      <th className="px-2 py-1.5">
                        {EN.toolsView.dnsColumns.success}
                      </th>
                      <th className="px-2 py-1.5">
                        {EN.toolsView.dnsColumns.minMs}
                      </th>
                      <th className="px-2 py-1.5">
                        {EN.toolsView.dnsColumns.avgMs}
                      </th>
                      <th className="px-2 py-1.5">
                        {EN.toolsView.dnsColumns.maxMs}
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1E2A35]">
                    {dnsResult.resolvers.map((row) => (
                      <tr
                        key={row.resolverIpv4}
                        className="hover:bg-[#11171D]/60"
                      >
                        <td className="px-2 py-1.5 font-mono-tech font-semibold text-[#00E5FF]">
                          {row.rank !== null ? `#${row.rank}` : "—"}
                        </td>
                        <td className="px-2 py-1.5">
                          <div className="font-semibold text-[#E6EEF6]">
                            {row.resolverName}
                          </div>
                          <div className="font-mono-tech text-[10px] text-[#6E8296]">
                            {row.resolverIpv4}
                          </div>
                        </td>
                        <td className="px-2 py-1.5 font-mono-tech text-[#8FA3B8]">
                          {row.probesSucceeded}/{row.probesSent}
                        </td>
                        <td className="px-2 py-1.5 font-mono-tech text-[#C8D6E5]">
                          {row.minMs !== null ? `${row.minMs}ms` : "—"}
                        </td>
                        <td className="px-2 py-1.5 font-mono-tech font-semibold text-[#10B981]">
                          {row.avgMs !== null
                            ? `${row.avgMs}ms`
                            : EN.toolsView.dnsUnreachableLabel}
                        </td>
                        <td className="px-2 py-1.5 font-mono-tech text-[#8FA3B8]">
                          {row.maxMs !== null ? `${row.maxMs}ms` : "—"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </CornerFramePanel>
      </div>
    </div>
  );
}
