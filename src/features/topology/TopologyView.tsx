import { useMemo, useState, type ReactNode } from "react";
import {
  CornerFramePanel,
  mapReadinessBadge,
  TacticalBadge,
} from "../../components/TacticalPrimitives";
import type {
  BootstrapStateResponse,
  DeviceCategory,
  DiscoveredDeviceRecord,
  LiveNetworkSnapshot,
  ScanProgressPayload,
  TimeMachineSnapshotDetail,
} from "../../lib/ipc";
import { EN } from "../../locales/en";

interface TopologyViewProps {
  readonly bootstrap: BootstrapStateResponse;
  readonly liveNetwork: LiveNetworkSnapshot | null;
  readonly devices: readonly DiscoveredDeviceRecord[];
  readonly playbackSnapshot?: TimeMachineSnapshotDetail | null;
  readonly isScanning: boolean;
  readonly scanProgress: ScanProgressPayload | null;
  readonly selectedDeviceId: string | null;
  readonly onSelectDevice: (deviceId: string) => void;
  readonly onStartScan: () => void;
  readonly onCancelScan: () => void;
  readonly onOpenSettings: () => void;
  readonly onRefresh: () => void;
  readonly onReturnToLive?: () => void;
}

interface PositionedNode {
  readonly device: DiscoveredDeviceRecord;
  readonly x: number;
  readonly y: number;
}

const CANVAS_WIDTH = 880;
const CANVAS_HEIGHT = 520;
const CENTER_X = 440;
const CENTER_Y = 258;
const INNER_RING_R = 124;
const OUTER_RING_R = 208;

const CATEGORY_FILTER_OPTIONS: readonly (DeviceCategory | "all")[] = [
  "all",
  "workstation",
  "mobile",
  "ioT",
  "mediaConsole",
  "printer",
];

function truncateLabel(text: string, maxLen: number): string {
  if (text.length <= maxLen) {
    return text;
  }
  return `${text.slice(0, maxLen - 1)}…`;
}

function resolveNodeColorClass(device: DiscoveredDeviceRecord): string {
  if (!device.isOnline) {
    return "topo-node-offline";
  }
  if (device.isThisHost) {
    return "topo-node-this-pc";
  }
  if (device.isNewlyDiscovered) {
    return "topo-node-new";
  }
  return "topo-node-online";
}

function resolveLinkColorClass(device: DiscoveredDeviceRecord): string {
  if (!device.isOnline) {
    return "topo-link-offline";
  }
  if (device.isThisHost) {
    return "topo-link-this-pc";
  }
  if (device.isNewlyDiscovered) {
    return "topo-link-new";
  }
  return "topo-link-online";
}

function renderSelectionBrackets(
  cx: number,
  cy: number,
  halfSpan: number,
  armLen: number,
): ReactNode {
  const left = cx - halfSpan;
  const right = cx + halfSpan;
  const top = cy - halfSpan;
  const bottom = cy + halfSpan;
  const d = [
    `M ${left + armLen} ${top} H ${left} V ${top + armLen}`,
    `M ${right - armLen} ${top} H ${right} V ${top + armLen}`,
    `M ${left + armLen} ${bottom} H ${left} V ${bottom - armLen}`,
    `M ${right - armLen} ${bottom} H ${right} V ${bottom - armLen}`,
  ].join(" ");

  return <path d={d} className="topo-selection-bracket" />;
}

function renderWireframeHardwareGlyph(
  category: DeviceCategory,
  cx: number,
  cy: number,
  isCenterGateway: boolean,
): ReactNode {
  if (isCenterGateway || category === "gateway") {
    const scale = isCenterGateway ? 1 : 0.82;
    const hw = Math.round(13 * scale);
    const bodyTop = cy + 1;
    const bodyHeight = isCenterGateway ? 9 : 7.5;
    const antBaseX = Math.round(8 * scale);
    const antTipX = Math.round(11 * scale);
    const antTipY = cy - Math.round(11 * scale);
    const arcX = Math.round(4 * scale);
    const arcY = cy - Math.round(5 * scale);
    const arcPeakY = cy - Math.round(9 * scale);

    return (
      <g>
        <rect
          x={cx - hw}
          y={bodyTop}
          width={hw * 2}
          height={bodyHeight}
          rx="1.5"
          className="topo-wireframe"
        />
        <line
          x1={cx - antBaseX}
          y1={bodyTop}
          x2={cx - antTipX}
          y2={antTipY}
          className="topo-wireframe"
        />
        <line
          x1={cx + antBaseX}
          y1={bodyTop}
          x2={cx + antTipX}
          y2={antTipY}
          className="topo-wireframe"
        />
        <path
          d={`M ${cx - arcX} ${arcY} Q ${cx} ${arcPeakY} ${cx + arcX} ${arcY}`}
          className="topo-wireframe"
        />
        <circle
          cx={cx - Math.round(8 * scale)}
          cy={bodyTop + bodyHeight / 2}
          r="1.2"
          className="topo-wireframe-accent"
        />
        <circle
          cx={cx - Math.round(4 * scale)}
          cy={bodyTop + bodyHeight / 2}
          r="1.2"
          className="topo-wireframe-accent"
        />
        <line
          x1={cx + Math.round(3 * scale)}
          y1={bodyTop + bodyHeight / 2}
          x2={cx + Math.round(9 * scale)}
          y2={bodyTop + bodyHeight / 2}
          className="topo-wireframe"
        />
      </g>
    );
  }

  switch (category) {
    case "thisHost":
    case "workstation":
      return (
        <g>
          <rect
            x={cx - 10.5}
            y={cy - 7.5}
            width="12.5"
            height="9.5"
            rx="1"
            className="topo-wireframe"
          />
          <line
            x1={cx - 4.25}
            y1={cy + 2}
            x2={cx - 4.25}
            y2={cy + 6}
            className="topo-wireframe"
          />
          <line
            x1={cx - 7.5}
            y1={cy + 6}
            x2={cx - 1}
            y2={cy + 6}
            className="topo-wireframe"
          />
          <rect
            x={cx + 4.5}
            y={cy - 7.5}
            width="6"
            height="13.5"
            rx="1"
            className="topo-wireframe"
          />
          <line
            x1={cx + 6.2}
            y1={cy - 4.5}
            x2={cx + 8.8}
            y2={cy - 4.5}
            className="topo-wireframe"
          />
          <circle
            cx={cx + 7.5}
            cy={cy + 3}
            r="1"
            className="topo-wireframe-accent"
          />
        </g>
      );

    case "mobile":
      return (
        <g>
          <rect
            x={cx - 5.5}
            y={cy - 9}
            width="11"
            height="18"
            rx="2"
            className="topo-wireframe"
          />
          <line
            x1={cx - 2}
            y1={cy - 6.2}
            x2={cx + 2}
            y2={cy - 6.2}
            className="topo-wireframe"
          />
          <circle
            cx={cx}
            cy={cy + 6}
            r="1"
            className="topo-wireframe-accent"
          />
        </g>
      );

    case "mediaConsole":
      return (
        <g>
          <rect
            x={cx - 10.5}
            y={cy - 7}
            width="21"
            height="12"
            rx="1"
            className="topo-wireframe"
          />
          <line
            x1={cx}
            y1={cy + 5}
            x2={cx}
            y2={cy + 8}
            className="topo-wireframe"
          />
          <line
            x1={cx - 5.5}
            y1={cy + 8}
            x2={cx + 5.5}
            y2={cy + 8}
            className="topo-wireframe"
          />
        </g>
      );

    case "ioT":
      return (
        <g>
          <rect
            x={cx - 5}
            y={cy - 2.5}
            width="10"
            height="9.5"
            rx="1.5"
            className="topo-wireframe"
          />
          <line
            x1={cx - 8}
            y1={cy + 0.5}
            x2={cx - 5}
            y2={cy + 0.5}
            className="topo-wireframe"
          />
          <line
            x1={cx - 8}
            y1={cy + 4}
            x2={cx - 5}
            y2={cy + 4}
            className="topo-wireframe"
          />
          <line
            x1={cx + 5}
            y1={cy + 0.5}
            x2={cx + 8}
            y2={cy + 0.5}
            className="topo-wireframe"
          />
          <line
            x1={cx + 5}
            y1={cy + 4}
            x2={cx + 8}
            y2={cy + 4}
            className="topo-wireframe"
          />
          <path
            d={`M ${cx - 3.5} ${cy - 5.5} Q ${cx} ${cy - 8.5} ${cx + 3.5} ${cy - 5.5}`}
            className="topo-wireframe"
          />
          <path
            d={`M ${cx - 6} ${cy - 8} Q ${cx} ${cy - 12} ${cx + 6} ${cy - 8}`}
            className="topo-wireframe"
          />
        </g>
      );

    case "printer":
      return (
        <g>
          <path
            d={`M ${cx - 5.5} ${cy - 2.5} V ${cy - 8} H ${cx + 5.5} V ${cy - 2.5}`}
            className="topo-wireframe"
          />
          <rect
            x={cx - 9}
            y={cy - 2.5}
            width="18"
            height="8"
            rx="1.5"
            className="topo-wireframe"
          />
          <rect
            x={cx - 5}
            y={cy + 3.5}
            width="10"
            height="5"
            className="topo-wireframe"
          />
        </g>
      );

    case "unknown": {
      const hexPoints = [
        `${cx - 4.8},${cy - 8.2}`,
        `${cx + 4.8},${cy - 8.2}`,
        `${cx + 9.5},${cy}`,
        `${cx + 4.8},${cy + 8.2}`,
        `${cx - 4.8},${cy + 8.2}`,
        `${cx - 9.5},${cy}`,
      ].join(" ");
      return (
        <g>
          <polygon points={hexPoints} className="topo-wireframe" />
          <circle cx={cx} cy={cy} r="1.6" className="topo-wireframe-accent" />
        </g>
      );
    }
  }
}

export function TopologyView({
  bootstrap,
  liveNetwork,
  devices,
  playbackSnapshot = null,
  isScanning,
  scanProgress,
  selectedDeviceId,
  onSelectDevice,
  onStartScan,
  onCancelScan,
  onOpenSettings,
  onRefresh,
  onReturnToLive,
}: TopologyViewProps): ReactNode {
  const isTrusted = bootstrap.trustPosture === "trustedHome";
  const isPlayback = playbackSnapshot !== null;
  const activeDevices = isPlayback ? playbackSnapshot.devices : devices;
  const net = liveNetwork ?? bootstrap.liveNetwork;

  const [onlineOnly, setOnlineOnly] = useState<boolean>(false);
  const [categoryFilter, setCategoryFilter] = useState<DeviceCategory | "all">(
    "all",
  );
  const [zoomScale, setZoomScale] = useState<number>(1);

  const reasonText =
    net !== null
      ? EN.trustReasons[net.statusReason]
      : EN.trustReasons.noActiveAdapter;

  const categoryBadge =
    net === null
      ? { label: EN.networkCategories.unknown, tone: "neutral" as const }
      : net.networkCategory === "private" ||
          net.networkCategory === "domainAuthenticated"
        ? {
            label: EN.networkCategories[net.networkCategory],
            tone: "green" as const,
          }
        : net.networkCategory === "public"
          ? { label: EN.networkCategories.public, tone: "amber" as const }
          : { label: EN.networkCategories.unknown, tone: "neutral" as const };

  const ipv4Display =
    net !== null && net.ipv4Address !== null
      ? net.subnetPrefix !== null
        ? `${net.ipv4Address} ${EN.shellControls.slashSeparator} ${net.subnetPrefix}`
        : net.ipv4Address
      : EN.topologyView.fields.unavailable;

  const subsystemRows = [
    {
      label: EN.topologyView.subsystems.storageEngine,
      badge: mapReadinessBadge(bootstrap.workspaceReadiness.storageEngine),
    },
    {
      label: EN.topologyView.subsystems.discoveryEngine,
      badge: mapReadinessBadge(bootstrap.workspaceReadiness.discoveryEngine),
    },
    {
      label: EN.topologyView.subsystems.telemetryEngine,
      badge: mapReadinessBadge(bootstrap.workspaceReadiness.telemetryEngine),
    },
    {
      label: EN.topologyView.subsystems.defenseRadar,
      badge: mapReadinessBadge(bootstrap.workspaceReadiness.defenseRadar),
    },
    {
      label: EN.topologyView.subsystems.rulesEngine,
      badge: mapReadinessBadge(bootstrap.workspaceReadiness.rulesEngine),
    },
  ];

  const { gatewayNode, positionedPeers } = useMemo(() => {
    const gw = activeDevices.find((d) => d.isGateway) ?? null;
    const filteredPeers = activeDevices.filter((d) => {
      if (d.isGateway) {
        return false;
      }
      if (onlineOnly && !d.isOnline) {
        return false;
      }
      if (
        categoryFilter !== "all" &&
        !d.isThisHost &&
        d.effectiveCategory !== categoryFilter
      ) {
        return false;
      }
      return true;
    });

    const innerPeers = filteredPeers.slice(0, 6);
    const outerPeers = filteredPeers.slice(6, 26);

    const nodes: PositionedNode[] = [];

    innerPeers.forEach((peer, index) => {
      const count = innerPeers.length;
      const angle = -Math.PI / 2 + (index * 2 * Math.PI) / Math.max(1, count);
      nodes.push({
        device: peer,
        x: Math.round(CENTER_X + INNER_RING_R * Math.cos(angle)),
        y: Math.round(CENTER_Y + INNER_RING_R * Math.sin(angle)),
      });
    });

    outerPeers.forEach((peer, index) => {
      const count = outerPeers.length;
      const angle =
        -Math.PI / 2 +
        Math.PI / Math.max(2, count) +
        (index * 2 * Math.PI) / Math.max(1, count);
      nodes.push({
        device: peer,
        x: Math.round(CENTER_X + OUTER_RING_R * Math.cos(angle)),
        y: Math.round(CENTER_Y + OUTER_RING_R * Math.sin(angle)),
      });
    });

    return {
      gatewayNode: gw,
      positionedPeers: nodes,
    };
  }, [activeDevices, onlineOnly, categoryFilter]);

  const vbWidth = Math.round(CANVAS_WIDTH / zoomScale);
  const vbHeight = Math.round(CANVAS_HEIGHT / zoomScale);
  const vbX = Math.round(CENTER_X - vbWidth / 2);
  const vbY = Math.round(CENTER_Y - vbHeight / 2);

  return (
    <div className="grid h-full w-full grid-cols-1 gap-4 p-4 xl:grid-cols-12">
      <CornerFramePanel className="flex flex-col justify-between bg-[#06080A]/90 p-4 xl:col-span-8">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E2A35] pb-3">
          <div>
            <h1 className="font-hud text-[17px] font-semibold text-[#E6EEF6]">
              {EN.topologyView.title}
            </h1>
            <p className="text-[12px] text-[#8FA3B8]">
              {EN.topologyView.subtitle}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <TacticalBadge
              label={
                isTrusted
                  ? EN.topologyView.trustedBadge
                  : EN.topologyView.passiveBadge
              }
              tone={isTrusted ? "green" : "amber"}
            />

            {isTrusted ? (
              isScanning ? (
                <button
                  type="button"
                  onClick={onCancelScan}
                  className="border border-[#FFB000] bg-[#FFB000]/15 px-3 py-1 font-hud text-[12px] font-semibold text-[#FFB000] transition-colors hover:bg-[#FFB000]/25"
                >
                  {EN.topologyView.cancelScanButton}
                </button>
              ) : (
                <button
                  type="button"
                  onClick={onStartScan}
                  className="border border-[#00E5FF] bg-[#00E5FF]/15 px-3 py-1 font-hud text-[12px] font-semibold text-[#00E5FF] transition-colors hover:bg-[#00E5FF]/25"
                >
                  {EN.topologyView.scanButton}
                </button>
              )
            ) : null}
          </div>
        </div>

        {isTrusted || isPlayback ? (
          <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 border border-[#1E2A35] bg-[#0C1014] px-3 py-1.5">
            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                onClick={() => setOnlineOnly((prev) => !prev)}
                className={`border px-2 py-0.5 text-[11px] transition-colors ${
                  onlineOnly
                    ? "border-[#00E5FF]/60 bg-[#00E5FF]/15 text-[#00E5FF]"
                    : "border-[#1E2A35] bg-[#11171D] text-[#8FA3B8] hover:text-[#E6EEF6]"
                }`}
              >
                {onlineOnly
                  ? EN.topologyView.filterOnlineOnly
                  : EN.topologyView.filterAll}
              </button>

              {CATEGORY_FILTER_OPTIONS.map((cat) => {
                const active = categoryFilter === cat;
                const label =
                  cat === "all"
                    ? EN.devicesView.filterCategoryAll
                    : EN.deviceCategories[cat];
                return (
                  <button
                    key={cat}
                    type="button"
                    onClick={() => setCategoryFilter(cat)}
                    className={`border px-2 py-0.5 text-[11px] transition-colors ${
                      active
                        ? "border-[#00E5FF]/60 bg-[#11171D] text-[#00E5FF]"
                        : "border-transparent bg-transparent text-[#7B90A4] hover:border-[#1E2A35] hover:text-[#D8E2EC]"
                    }`}
                  >
                    {label}
                  </button>
                );
              })}
            </div>

            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() =>
                  setZoomScale((s) => Math.min(1.6, Number((s + 0.2).toFixed(2))))
                }
                className="border border-[#1E2A35] bg-[#11171D] px-2 py-0.5 font-mono-tech text-[10px] text-[#9FB1C4] hover:border-[#00E5FF] hover:text-[#00E5FF]"
              >
                {EN.topologyView.zoomIn}
              </button>
              <button
                type="button"
                onClick={() =>
                  setZoomScale((s) => Math.max(0.75, Number((s - 0.2).toFixed(2))))
                }
                className="border border-[#1E2A35] bg-[#11171D] px-2 py-0.5 font-mono-tech text-[10px] text-[#9FB1C4] hover:border-[#00E5FF] hover:text-[#00E5FF]"
              >
                {EN.topologyView.zoomOut}
              </button>
              <button
                type="button"
                onClick={() => setZoomScale(1)}
                className="border border-[#1E2A35] bg-[#11171D] px-2 py-0.5 font-mono-tech text-[10px] text-[#9FB1C4] hover:border-[#00E5FF] hover:text-[#00E5FF]"
              >
                {EN.topologyView.zoomReset}
              </button>
            </div>
          </div>
        ) : null}

        {isPlayback ? (
          <div className="mt-2 flex flex-wrap items-center justify-between gap-3 border border-[#FFB000] bg-[#1F1605] px-4 py-2.5">
            <div className="flex flex-wrap items-center gap-3">
              <TacticalBadge
                label={EN.bottomStrip.timeMachineStatusPlayback}
                tone="amber"
              />
              <span className="font-mono-tech text-[12px] font-semibold text-[#FFD166]">
                {EN.bottomStrip.playbackBannerPrefix}{" "}
                {playbackSnapshot.summary.capturedAtUtc
                  .replace("T", " ")
                  .slice(0, 19)}{" "}
                UTC
              </span>
              <span className="font-mono-tech text-[11px] text-[#D8B467]">
                ({EN.bottomStrip.playbackBannerReasonPrefix}{" "}
                {playbackSnapshot.summary.triggerReason} ·{" "}
                {playbackSnapshot.summary.onlineCount}/
                {playbackSnapshot.summary.totalCount}{" "}
                {EN.bottomStrip.onlineDevicesSuffix}
                {playbackSnapshot.summary.exposureScore !== null
                  ? ` · ${EN.bottomStrip.scorePrefix} ${playbackSnapshot.summary.exposureScore}/100`
                  : ""}
                )
              </span>
            </div>
            {onReturnToLive !== undefined ? (
              <button
                type="button"
                onClick={onReturnToLive}
                className="border border-[#FFB000] bg-[#0C1014] px-3 py-1 font-hud text-[11px] font-semibold text-[#FFB000] hover:bg-[#2E2108]"
              >
                {EN.bottomStrip.returnToLiveButton}
              </button>
            ) : null}
          </div>
        ) : null}

        {isScanning && scanProgress !== null ? (
          <div className="mt-2 flex items-center justify-between border border-[#00E5FF]/40 bg-[#00E5FF]/10 px-3 py-1.5 font-mono-tech text-[11px] text-[#00E5FF]">
            <span>
              {scanProgress.phase === "protocolEnrichment"
                ? EN.topologyView.scanningEnrichLabel
                : EN.topologyView.scanningIcmpLabel}
            </span>
            <span>
              {scanProgress.probedHosts}
              {EN.shellControls.slashSeparator}
              {scanProgress.totalHosts} {EN.topologyView.hostsUnit}{" "}
              {EN.shellControls.dotSeparator} {scanProgress.discoveredCount}{" "}
              {EN.topologyView.foundUnit}
            </span>
          </div>
        ) : null}

        {isTrusted || isPlayback ? (
          <div className="relative my-3 flex flex-1 flex-col items-center justify-center border border-[#1E2A35] bg-[#06080A]">
            <svg
              viewBox={`${vbX} ${vbY} ${vbWidth} ${vbHeight}`}
              className="h-[390px] w-full select-none"
            >
              <line
                x1="0"
                y1={CENTER_Y}
                x2={CANVAS_WIDTH}
                y2={CENTER_Y}
                stroke="#131C24"
                strokeWidth="1"
              />
              <line
                x1={CENTER_X}
                y1="0"
                x2={CENTER_X}
                y2={CANVAS_HEIGHT}
                stroke="#131C24"
                strokeWidth="1"
              />
              <circle
                cx={CENTER_X}
                cy={CENTER_Y}
                r={INNER_RING_R}
                fill="none"
                stroke="#1E2A35"
                strokeWidth="1"
                strokeDasharray="3 3"
              />
              <circle
                cx={CENTER_X}
                cy={CENTER_Y}
                r={OUTER_RING_R}
                fill="none"
                stroke="#1E2A35"
                strokeWidth="1"
                strokeDasharray="5 5"
              />

              {positionedPeers.map(({ device, x, y }) => {
                const isSelected = selectedDeviceId === device.id;
                const linkClass = resolveLinkColorClass(device);
                return (
                  <line
                    key={`link_${device.id}`}
                    x1={CENTER_X}
                    y1={CENTER_Y}
                    x2={x}
                    y2={y}
                    className={linkClass}
                    strokeOpacity={
                      isSelected ? "0.95" : device.isOnline ? "0.45" : "0.25"
                    }
                    strokeWidth={isSelected ? "1.8" : "1.1"}
                    strokeDasharray={device.isOnline ? undefined : "4 4"}
                  />
                );
              })}

              {gatewayNode !== null ? (
                <g
                  onClick={() => onSelectDevice(gatewayNode.id)}
                  className={`cursor-pointer ${
                    gatewayNode.isOnline
                      ? "topo-node-online"
                      : "topo-node-offline"
                  }`}
                >
                  <circle
                    cx={CENTER_X}
                    cy={CENTER_Y}
                    r="22"
                    className="topo-backdrop-mask"
                  />
                  {selectedDeviceId === gatewayNode.id
                    ? renderSelectionBrackets(CENTER_X, CENTER_Y, 26, 7)
                    : null}
                  {renderWireframeHardwareGlyph(
                    gatewayNode.effectiveCategory,
                    CENTER_X,
                    CENTER_Y,
                    true,
                  )}
                  <text
                    x={CENTER_X}
                    y={CENTER_Y + 38}
                    textAnchor="middle"
                    fill="#E6EEF6"
                    className="font-hud text-[11px] font-semibold"
                  >
                    {truncateLabel(gatewayNode.displayName, 22)}
                  </text>
                  <text
                    x={CENTER_X}
                    y={CENTER_Y + 50}
                    textAnchor="middle"
                    fill="currentColor"
                    className="font-mono-tech text-[9px]"
                  >
                    {gatewayNode.ipv4Address}
                  </text>
                </g>
              ) : null}

              {positionedPeers.map(({ device, x, y }) => {
                const isSelected = selectedDeviceId === device.id;
                const nodeColorClass = resolveNodeColorClass(device);

                const badgeText = device.isThisHost
                  ? EN.topologyView.nodeBadgeThisPc
                  : device.isNewlyDiscovered
                    ? EN.topologyView.nodeBadgeNew
                    : !device.isOnline
                      ? EN.topologyView.nodeBadgeOffline
                      : null;

                return (
                  <g
                    key={device.id}
                    onClick={() => onSelectDevice(device.id)}
                    className={`cursor-pointer ${nodeColorClass}`}
                  >
                    <circle cx={x} cy={y} r="16" className="topo-backdrop-mask" />
                    {isSelected
                      ? renderSelectionBrackets(x, y, 20, 6)
                      : null}
                    {renderWireframeHardwareGlyph(
                      device.effectiveCategory,
                      x,
                      y,
                      false,
                    )}

                    {badgeText !== null ? (
                      <text
                        x={x}
                        y={y - 25}
                        textAnchor="middle"
                        fill="currentColor"
                        className="font-mono-tech text-[8px] font-semibold"
                      >
                        {badgeText}
                      </text>
                    ) : null}

                    <text
                      x={x}
                      y={y + 32}
                      textAnchor="middle"
                      fill={device.isOnline ? "#E6EEF6" : "#7B90A4"}
                      className="font-hud text-[10px] font-medium"
                    >
                      {truncateLabel(device.displayName, 20)}
                    </text>
                    <text
                      x={x}
                      y={y + 44}
                      textAnchor="middle"
                      fill={device.isOnline ? "#8FA3B8" : "#526577"}
                      className="font-mono-tech text-[9px]"
                    >
                      {device.ipv4Address}
                      {device.latencyMs !== null
                        ? ` · ${device.latencyMs}${EN.topologyView.latencyUnit}`
                        : ""}
                    </text>
                  </g>
                );
              })}
            </svg>

            <div className="flex w-full flex-wrap items-center justify-between gap-2 border-t border-[#1E2A35] bg-[#0C1014] px-3 py-2">
              <div className="flex flex-wrap items-center gap-3 font-mono-tech text-[10px] text-[#8FA3B8]">
                <span className="flex items-center gap-1.5">
                  <span className="h-2 w-2 bg-[#00E5FF]" />
                  {EN.topologyView.legendThisPc}
                </span>
                <span className="flex items-center gap-1.5">
                  <span className="h-2 w-2 bg-[#10B981]" />
                  {EN.topologyView.legendOnline}
                </span>
                <span className="flex items-center gap-1.5">
                  <span className="h-2 w-2 bg-[#FFB000]" />
                  {EN.topologyView.legendNew}
                </span>
                <span className="flex items-center gap-1.5">
                  <span className="h-2 w-2 bg-[#4E6173]" />
                  {EN.topologyView.legendOffline}
                </span>
              </div>
              <span className="text-[11px] text-[#8FA3B8]">
                {EN.topologyView.emptyTrustedHint}
              </span>
            </div>
          </div>
        ) : (
          <div className="relative my-4 flex flex-1 flex-col items-center justify-center border border-[#1E2A35] bg-[#06080A] px-6 py-8">
            <svg
              viewBox="0 0 320 200"
              fill="none"
              className="h-40 w-full max-w-[320px]"
            >
              <line x1="0" y1="100" x2="320" y2="100" stroke="#1E2A35" strokeWidth="1" />
              <line x1="160" y1="0" x2="160" y2="200" stroke="#1E2A35" strokeWidth="1" />
              <circle
                cx="160"
                cy="100"
                r="80"
                stroke="#1E2A35"
                strokeWidth="1"
                strokeDasharray="4 4"
              />
              <circle cx="160" cy="100" r="48" stroke="#1E2A35" strokeWidth="1" />
              <circle
                cx="160"
                cy="100"
                r="20"
                stroke="#FFB000"
                strokeOpacity="0.7"
                strokeWidth="1.2"
              />
              <rect
                x="155"
                y="95"
                width="10"
                height="10"
                stroke="#00E5FF"
                strokeWidth="1.5"
                fill="#0C1014"
              />
            </svg>

            <div className="mt-3 max-w-md text-center">
              <div className="font-hud text-[15px] font-semibold text-[#FFB000]">
                {EN.topologyView.canvasHeadlinePassive}
              </div>
              <p className="mt-1 text-[12px] text-[#9FB1C4]">
                {EN.topologyView.canvasSublinePassive}
              </p>
              {net?.networkCategory === "public" ? (
                <p className="mt-2 border border-[#FFB000]/45 bg-[#FFB000]/10 px-3 py-1.5 text-[11px] text-[#FFB000]">
                  {EN.topologyView.publicProfileHint}
                </p>
              ) : null}
            </div>
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-3 border border-[#1E2A35] bg-[#0C1014] p-3">
          <p className="max-w-xl text-[12px] leading-relaxed text-[#C8D6E5]">
            {reasonText}
          </p>
          <button
            type="button"
            onClick={onOpenSettings}
            className="shrink-0 border border-[#00E5FF]/60 bg-[#00E5FF]/10 px-3 py-1.5 font-hud text-[12px] font-medium text-[#00E5FF] transition-colors hover:bg-[#00E5FF]/20 focus:outline-none"
          >
            {EN.topologyView.manageTrustButton}
          </button>
        </div>
      </CornerFramePanel>

      <div className="flex flex-col gap-4 xl:col-span-4">
        <CornerFramePanel className="p-4">
          <div className="flex items-center justify-between border-b border-[#1E2A35] pb-2.5">
            <h2 className="font-hud text-[14px] font-semibold text-[#E6EEF6]">
              {EN.topologyView.connectionCardTitle}
            </h2>
            <button
              type="button"
              onClick={onRefresh}
              className="border border-[#1E2A35] bg-[#11171D] px-2.5 py-1 text-[11px] text-[#C8D6E5] transition-colors hover:border-[#00E5FF] hover:text-[#00E5FF] focus:outline-none"
            >
              {EN.topologyView.refreshButton}
            </button>
          </div>

          <div className="mt-3 divide-y divide-[#1E2A35] border border-[#1E2A35] bg-[#11171D]">
            <div className="flex items-center justify-between px-3 py-2">
              <span className="text-[12px] text-[#8FA3B8]">
                {EN.topologyView.fields.networkName}
              </span>
              <span className="text-[12px] font-medium text-[#E6EEF6]">
                {net !== null
                  ? net.matchedTrustedNetworkName ?? net.networkProfileName
                  : EN.topologyView.fields.unavailable}
              </span>
            </div>
            <div className="flex items-center justify-between px-3 py-2">
              <span className="text-[12px] text-[#8FA3B8]">
                {EN.topologyView.fields.adapter}
              </span>
              <span className="text-[12px] text-[#C8D6E5]">
                {net !== null
                  ? net.interfaceName
                  : EN.topologyView.fields.unavailable}
              </span>
            </div>
            <div className="flex items-center justify-between px-3 py-2">
              <span className="text-[12px] text-[#8FA3B8]">
                {EN.topologyView.fields.category}
              </span>
              <TacticalBadge
                label={categoryBadge.label}
                tone={categoryBadge.tone}
              />
            </div>
            <div className="flex items-center justify-between px-3 py-2">
              <span className="text-[12px] text-[#8FA3B8]">
                {EN.topologyView.fields.ipv4Subnet}
              </span>
              <span className="font-mono-tech text-[11px] text-[#00E5FF]">
                {ipv4Display}
              </span>
            </div>
            <div className="flex items-center justify-between px-3 py-2">
              <span className="text-[12px] text-[#8FA3B8]">
                {EN.topologyView.fields.gatewayIp}
              </span>
              <span className="font-mono-tech text-[11px] text-[#C8D6E5]">
                {net?.gatewayIpv4 ?? EN.topologyView.fields.unavailable}
              </span>
            </div>
            <div className="flex items-center justify-between px-3 py-2">
              <span className="text-[12px] text-[#8FA3B8]">
                {EN.topologyView.fields.gatewayMac}
              </span>
              <span className="font-mono-tech text-[11px] text-[#C8D6E5]">
                {net?.gatewayMac ?? EN.topologyView.fields.unavailable}
              </span>
            </div>
            {net?.wifiBssid !== null && net?.wifiBssid !== undefined ? (
              <div className="flex items-center justify-between px-3 py-2">
                <span className="text-[12px] text-[#8FA3B8]">
                  {EN.topologyView.fields.wifiBssid}
                </span>
                <span className="font-mono-tech text-[11px] text-[#C8D6E5]">
                  {net.wifiBssid}
                </span>
              </div>
            ) : null}
          </div>
        </CornerFramePanel>

        <CornerFramePanel className="p-4">
          <h2 className="mb-2.5 font-hud text-[14px] font-semibold text-[#E6EEF6]">
            {EN.topologyView.readinessCardTitle}
          </h2>
          <div className="divide-y divide-[#1E2A35] border border-[#1E2A35] bg-[#11171D]">
            {subsystemRows.map((row) => (
              <div
                key={row.label}
                className="flex items-center justify-between gap-2 px-3 py-2"
              >
                <span className="text-[12px] text-[#C8D6E5]">{row.label}</span>
                <TacticalBadge label={row.badge.label} tone={row.badge.tone} />
              </div>
            ))}
          </div>
        </CornerFramePanel>
      </div>
    </div>
  );
}
