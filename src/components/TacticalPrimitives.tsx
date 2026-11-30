import type { ReactNode } from "react";
import type { SubsystemReadiness } from "../lib/ipc";
import { EN } from "../locales/en";

export type BadgeTone = "cyan" | "amber" | "green" | "crimson" | "neutral";

interface TacticalBadgeProps {
  readonly label: string;
  readonly tone: BadgeTone;
}

const TONE_CLASSES: Record<BadgeTone, string> = {
  cyan: "border-[#00E5FF]/50 bg-[#00E5FF]/10 text-[#00E5FF]",
  amber: "border-[#FFB000]/55 bg-[#FFB000]/10 text-[#FFB000]",
  green: "border-[#10B981]/50 bg-[#10B981]/10 text-[#10B981]",
  crimson: "border-[#FF2A4B]/55 bg-[#FF2A4B]/10 text-[#FF2A4B]",
  neutral: "border-[#1E2A35] bg-[#11171D] text-[#8FA3B8]",
};

export function TacticalBadge({ label, tone }: TacticalBadgeProps): ReactNode {
  return (
    <span
      className={`inline-flex items-center border px-1.5 py-0.5 font-mono-tech text-[10px] font-medium tracking-[0.08em] uppercase ${TONE_CLASSES[tone]}`}
    >
      {label}
    </span>
  );
}

export function mapReadinessBadge(readiness: SubsystemReadiness): {
  readonly label: string;
  readonly tone: BadgeTone;
} {
  switch (readiness) {
    case "ready":
      return { label: EN.readiness.ready, tone: "green" };
    case "sandboxRestricted":
      return { label: EN.readiness.sandboxRestricted, tone: "amber" };
    case "standby":
      return { label: EN.readiness.standby, tone: "neutral" };
    case "notInitialized":
      return { label: EN.readiness.notInitialized, tone: "neutral" };
  }
}

interface CornerFramePanelProps {
  readonly children: ReactNode;
  readonly className?: string;
}

export function CornerFramePanel({
  children,
  className = "",
}: CornerFramePanelProps): ReactNode {
  return (
    <div className={`relative border border-[#1E2A35] bg-[#0C1014] ${className}`}>
      <span className="pointer-events-none absolute -top-px -left-px h-2 w-2 border-t border-l border-[#00E5FF]" />
      <span className="pointer-events-none absolute -top-px -right-px h-2 w-2 border-t border-r border-[#00E5FF]" />
      <span className="pointer-events-none absolute -bottom-px -left-px h-2 w-2 border-b border-l border-[#00E5FF]" />
      <span className="pointer-events-none absolute -right-px -bottom-px h-2 w-2 border-r border-b border-[#00E5FF]" />
      {children}
    </div>
  );
}
