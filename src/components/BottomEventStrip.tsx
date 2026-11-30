import { useEffect, useRef, type ReactNode } from "react";
import type {
  TimeMachineSnapshotDetail,
  TimeMachineSnapshotSummary,
  TrustPosture,
} from "../lib/ipc";
import { EN } from "../locales/en";
import type { EventSeverity, RuntimeEventEntry } from "../types/navigation";
import { TacticalBadge } from "./TacticalPrimitives";

interface BottomEventStripProps {
  readonly isExpanded: boolean;
  readonly onToggle: () => void;
  readonly events: readonly RuntimeEventEntry[];
  readonly trustPosture: TrustPosture;
  readonly snapshots: readonly TimeMachineSnapshotSummary[];
  readonly activePlaybackSnapshot: TimeMachineSnapshotDetail | null;
  readonly isCapturingSnapshot: boolean;
  readonly onSelectSnapshotId: (snapshotId: number) => void;
  readonly onReturnToLive: () => void;
  readonly onCaptureSnapshot: () => void;
}

const SEVERITY_DOT_CLASSES: Record<EventSeverity, string> = {
  cyan: "bg-[#00E5FF]",
  amber: "bg-[#FFB000]",
  green: "bg-[#10B981]",
  crimson: "bg-[#FF2A4B]",
};

function formatSnapshotShortTime(isoUtc: string): string {
  if (isoUtc.length >= 19) {
    return `${isoUtc.slice(5, 10)} ${isoUtc.slice(11, 19)} UTC`;
  }
  return isoUtc;
}

export function BottomEventStrip({
  isExpanded,
  onToggle,
  events,
  trustPosture,
  snapshots,
  activePlaybackSnapshot,
  isCapturingSnapshot,
  onSelectSnapshotId,
  onReturnToLive,
  onCaptureSnapshot,
}: BottomEventStripProps): ReactNode {
  const viewportRef = useRef<HTMLDivElement | null>(null);
  const stickToBottomRef = useRef<boolean>(true);
  const prevCountRef = useRef<number>(events.length);

  const handleViewportScroll = () => {
    const el = viewportRef.current;
    if (el === null) {
      return;
    }
    const distanceFromBottom = el.scrollHeight - el.scrollTop - el.clientHeight;
    stickToBottomRef.current = distanceFromBottom <= 36;
  };

  useEffect(() => {
    if (!isExpanded) {
      prevCountRef.current = events.length;
      return;
    }
    const el = viewportRef.current;
    if (el === null) {
      return;
    }
    const hasNewEntries = events.length !== prevCountRef.current;
    prevCountRef.current = events.length;
    if (stickToBottomRef.current || hasNewEntries) {
      el.scrollTop = el.scrollHeight;
      stickToBottomRef.current = true;
    }
  }, [events, isExpanded]);

  const isPlaybackActive = activePlaybackSnapshot !== null;
  const activeIndex = isPlaybackActive
    ? snapshots.findIndex((s) => s.id === activePlaybackSnapshot.summary.id)
    : snapshots.length;

  const sliderMax = snapshots.length;
  const sliderValue = activeIndex >= 0 ? activeIndex : snapshots.length;

  const handleRangeChange = (rawVal: string) => {
    const idx = Number.parseInt(rawVal, 10);
    if (Number.isNaN(idx) || idx >= snapshots.length) {
      onReturnToLive();
      return;
    }
    const target = snapshots[idx];
    if (target !== undefined) {
      onSelectSnapshotId(target.id);
    }
  };

  const handleStepPrev = () => {
    if (snapshots.length === 0) {
      return;
    }
    if (!isPlaybackActive) {
      const last = snapshots[snapshots.length - 1];
      if (last !== undefined) {
        onSelectSnapshotId(last.id);
      }
      return;
    }
    if (activeIndex > 0) {
      const prev = snapshots[activeIndex - 1];
      if (prev !== undefined) {
        onSelectSnapshotId(prev.id);
      }
    }
  };

  const handleStepNext = () => {
    if (!isPlaybackActive) {
      return;
    }
    if (activeIndex >= 0 && activeIndex + 1 < snapshots.length) {
      const next = snapshots[activeIndex + 1];
      if (next !== undefined) {
        onSelectSnapshotId(next.id);
      }
    } else {
      onReturnToLive();
    }
  };

  return (
    <section className="shrink-0 border-t border-[#1E2A35] bg-[#0C1014]">
      <div className="flex h-[28px] items-center justify-between bg-[#11171D] px-3.5">
        <div className="flex items-center gap-3">
          <span className="font-hud text-[11px] font-semibold text-[#D8E2EC]">
            {EN.bottomStrip.streamTitle}
          </span>
          <span className="h-3 w-px bg-[#1E2A35]" />
          <span className="text-[11px] text-[#7B90A4]">
            {EN.bottomStrip.timeMachineTitle}
          </span>
          <TacticalBadge
            label={
              isPlaybackActive
                ? EN.bottomStrip.timeMachineStatusPlayback
                : EN.bottomStrip.timeMachineStatusLive
            }
            tone={isPlaybackActive ? "amber" : "cyan"}
          />
          <span className="hidden font-mono-tech text-[10px] text-[#5D7285] sm:inline">
            {snapshots.length} {EN.bottomStrip.snapshotsCountSuffix}
          </span>
        </div>

        <button
          type="button"
          onClick={onToggle}
          className="text-[11px] text-[#8FA3B8] hover:text-[#00E5FF] focus:outline-none"
        >
          {isExpanded
            ? EN.shellControls.closeStream
            : EN.shellControls.openStream}
        </button>
      </div>

      {isExpanded ? (
        <div className="grid h-[116px] grid-cols-1 divide-y divide-[#1E2A35] lg:grid-cols-12 lg:divide-x lg:divide-y-0">
          <div
            ref={viewportRef}
            onScroll={handleViewportScroll}
            className="hud-scrollbar overflow-y-auto bg-[#06080A] px-3.5 py-2 lg:col-span-7"
          >
            <div className="flex flex-col gap-1.5">
              {events.map((entry) => (
                <div
                  key={entry.id}
                  className="flex items-center gap-2.5 text-[12px]"
                >
                  <span className="shrink-0 font-mono-tech text-[11px] text-[#5D7285]">
                    {entry.timestampUtc}
                  </span>
                  <span
                    className={`h-1.5 w-1.5 shrink-0 ${SEVERITY_DOT_CLASSES[entry.severity]}`}
                  />
                  <span className="text-[#C8D6E5]">{entry.message}</span>
                </div>
              ))}
            </div>
          </div>

          <div className="flex flex-col justify-between bg-[#0C1014] px-3.5 py-2.5 lg:col-span-5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-mono-tech text-[10px] text-[#8FA3B8]">
                <span>{EN.bottomStrip.scrubberOrigin}</span>
                <span className="text-[#3C5064]">
                  {EN.shellControls.dotSeparator}
                </span>
                <span
                  className={
                    isPlaybackActive ? "text-[#FFB000]" : "text-[#00E5FF]"
                  }
                >
                  {isPlaybackActive
                    ? formatSnapshotShortTime(
                        activePlaybackSnapshot.summary.capturedAtUtc,
                      )
                    : EN.bottomStrip.scrubberCursorLive}
                </span>
              </div>

              <div className="flex items-center gap-1.5">
                {isPlaybackActive ? (
                  <button
                    type="button"
                    onClick={onReturnToLive}
                    className="border border-[#FFB000] bg-[#1F1605] px-2 py-0.5 font-hud text-[10px] font-semibold text-[#FFB000] hover:bg-[#2E2108]"
                  >
                    {EN.bottomStrip.returnToLiveButton}
                  </button>
                ) : trustPosture === "trustedHome" ? (
                  <button
                    type="button"
                    disabled={isCapturingSnapshot}
                    onClick={onCaptureSnapshot}
                    className="border border-[#1E2A35] bg-[#11171D] px-2 py-0.5 font-hud text-[10px] font-semibold text-[#00E5FF] hover:border-[#00E5FF] disabled:opacity-50"
                  >
                    {isCapturingSnapshot
                      ? EN.bottomStrip.capturingButton
                      : EN.bottomStrip.captureButton}
                  </button>
                ) : null}
              </div>
            </div>

            {snapshots.length > 0 ? (
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleStepPrev}
                  disabled={isPlaybackActive && activeIndex <= 0}
                  className="border border-[#1E2A35] bg-[#06080A] px-2 py-1 font-mono-tech text-[10px] text-[#8FA3B8] hover:border-[#00E5FF] hover:text-[#00E5FF] disabled:opacity-40"
                >
                  {EN.bottomStrip.prevSnapshotButton}
                </button>
                <input
                  type="range"
                  min={0}
                  max={sliderMax}
                  step={1}
                  value={sliderValue}
                  onChange={(e) => handleRangeChange(e.target.value)}
                  className="h-2 flex-1 cursor-pointer accent-[#00E5FF]"
                />
                <button
                  type="button"
                  onClick={handleStepNext}
                  disabled={!isPlaybackActive}
                  className="border border-[#1E2A35] bg-[#06080A] px-2 py-1 font-mono-tech text-[10px] text-[#8FA3B8] hover:border-[#00E5FF] hover:text-[#00E5FF] disabled:opacity-40"
                >
                  {EN.bottomStrip.nextSnapshotButton}
                </button>
              </div>
            ) : (
              <div className="border border-[#1E2A35] bg-[#06080A] px-2.5 py-1.5 text-[11px] text-[#6E8296]">
                {EN.bottomStrip.noSnapshotsHint}
              </div>
            )}

            <div className="flex items-center justify-between text-[11px] text-[#6E8296]">
              <span>
                {isPlaybackActive
                  ? `${activePlaybackSnapshot.summary.onlineCount} / ${activePlaybackSnapshot.summary.totalCount} ${EN.bottomStrip.onlineDevicesSuffix}`
                  : `${snapshots.length} ${EN.bottomStrip.snapshotsCountSuffix}`}
              </span>
              <span className="font-mono-tech text-[10px] text-[#8FA3B8]">
                {isPlaybackActive &&
                activePlaybackSnapshot.summary.exposureScore !== null
                  ? `${EN.bottomStrip.scorePrefix}: ${activePlaybackSnapshot.summary.exposureScore}/100`
                  : isPlaybackActive
                    ? activePlaybackSnapshot.summary.triggerReason
                    : EN.bottomStrip.scrubberCursorLive}
              </span>
            </div>
          </div>
        </div>
      ) : null}
    </section>
  );
}
