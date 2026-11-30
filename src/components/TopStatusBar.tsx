import type { ReactNode } from "react";
import type { BootstrapStateResponse } from "../lib/ipc";
import { EN } from "../locales/en";
import { LockIcon } from "./HudIcons";
import { TacticalBadge } from "./TacticalPrimitives";

interface TopStatusBarProps {
  readonly bootstrap: BootstrapStateResponse;
  readonly onLockRequest: () => void;
}

function formatTelemetryReadout(bootstrap: BootstrapStateResponse): string {
  if (bootstrap.sessionLockState === "locked") {
    return EN.topBar.throughputZero;
  }
  if (bootstrap.brokerStatus === "connected") {
    const mbps = bootstrap.liveThroughputBps / 1_000_000;
    return `${mbps.toFixed(1)}${EN.topBar.throughputUnit}`;
  }
  if (bootstrap.activeSocketCount > 0) {
    return `${bootstrap.activeSocketCount}${EN.topBar.socketsSuffix}`;
  }
  return EN.topBar.throughputZero;
}

export function TopStatusBar({
  bootstrap,
  onLockRequest,
}: TopStatusBarProps): ReactNode {
  const isLocked = bootstrap.sessionLockState === "locked";
  const isTrusted = !isLocked && bootstrap.trustPosture === "trustedHome";
  const postureLabel = isTrusted
    ? EN.topBar.posture.trustedHome
    : EN.topBar.posture.passiveSandbox;

  const networkBadgeLabel = isLocked
    ? EN.topBar.networkLocked
    : bootstrap.liveNetwork !== null &&
        bootstrap.liveNetwork.interfaceGuid.length > 0
      ? `${bootstrap.liveNetwork.networkProfileName} ${EN.shellControls.dotSeparator} ${bootstrap.liveNetwork.interfaceName}`
      : EN.topBar.networkFallbackOffline;

  const scoreText =
    bootstrap.securityScore === null
      ? EN.topBar.scoreUnverified
      : `${bootstrap.securityScore}${EN.topBar.scoreSuffix}`;

  const scoreColorClass =
    bootstrap.securityScore === null
      ? "text-[#9FB1C4]"
      : bootstrap.securityScore >= 85
        ? "text-[#10B981]"
        : bootstrap.securityScore >= 60
          ? "text-[#FFB000]"
          : "text-[#FF2A4B]";

  const brokerLabel = EN.topBar.broker[bootstrap.brokerStatus];
  const brokerDotClass =
    bootstrap.brokerStatus === "connected"
      ? "bg-[#10B981]"
      : bootstrap.brokerStatus === "accessDenied"
        ? "bg-[#FF2A4B]"
        : "bg-[#FFB000]";
  const brokerTextClass =
    bootstrap.brokerStatus === "connected"
      ? "text-[#10B981]"
      : bootstrap.brokerStatus === "accessDenied"
        ? "text-[#FF2A4B]"
        : "text-[#FFB000]";

  return (
    <header className="flex h-[36px] w-full shrink-0 items-center justify-between border-b border-[#1E2A35] bg-[#0C1014] px-3">
      <div className="flex items-center gap-3">
        <div className="flex items-center gap-2">
          <span className="h-3.5 w-1 bg-[#00E5FF]" />
          <span className="font-hud text-[13px] font-bold tracking-[0.14em] text-[#E6EEF6]">
            {EN.brand.mark}
          </span>
        </div>

        <span className="h-3.5 w-px bg-[#1E2A35]" />

        <div className="flex items-center gap-1.5">
          <TacticalBadge
            label={postureLabel}
            tone={isTrusted ? "green" : "amber"}
          />
          <span className="hidden border border-[#1E2A35] bg-[#11171D] px-2 py-0.5 text-[11px] text-[#C8D6E5] sm:inline-block">
            {networkBadgeLabel}
          </span>
        </div>
      </div>

      <div className="flex items-center gap-3.5">
        <div className="hidden items-center gap-1.5 lg:flex">
          <span className="text-[11px] text-[#7B90A4]">
            {EN.topBar.scoreLabel}
          </span>
          <span
            className={`border border-[#1E2A35] bg-[#11171D] px-2 py-0.5 font-mono-tech text-[11px] ${scoreColorClass}`}
          >
            {scoreText}
          </span>
        </div>

        <div className="hidden items-center gap-1.5 md:flex">
          <span className="text-[11px] text-[#7B90A4]">
            {EN.topBar.throughputLabel}
          </span>
          <span className="border border-[#1E2A35] bg-[#11171D] px-2 py-0.5 font-mono-tech text-[11px] text-[#00E5FF]">
            {formatTelemetryReadout(bootstrap)}
          </span>
        </div>

        <div className="hidden items-center gap-1.5 sm:flex">
          <span className="text-[11px] text-[#7B90A4]">
            {EN.topBar.brokerLabel}
          </span>
          <div className="flex items-center gap-1.5 border border-[#1E2A35] bg-[#11171D] px-2 py-0.5">
            <span className={`h-1.5 w-1.5 ${brokerDotClass}`} />
            <span
              className={`font-mono-tech text-[10px] tracking-[0.06em] ${brokerTextClass}`}
            >
              {brokerLabel}
            </span>
          </div>
        </div>

        <button
          type="button"
          disabled={isLocked}
          onClick={onLockRequest}
          title={EN.topBar.lockButtonTooltip}
          aria-label={EN.topBar.lockButtonTooltip}
          className="flex h-[24px] items-center gap-1.5 border border-[#1E2A35] bg-[#11171D] px-2.5 font-mono-tech text-[10px] font-medium tracking-[0.08em] text-[#D8E2EC] transition-colors hover:border-[#00E5FF] hover:text-[#00E5FF] focus:border-[#00E5FF] focus:outline-none disabled:opacity-50"
        >
          <LockIcon />
          <span>{isLocked ? EN.topBar.lockedBadge : EN.topBar.lockButton}</span>
        </button>
      </div>
    </header>
  );
}
