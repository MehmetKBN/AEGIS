import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import {
  pingDevice,
  updateDeviceMetadata,
  type DeviceCategory,
  type DiscoveredDeviceRecord,
  type OpenPortFinding,
  type PortRiskSeverity,
} from "../lib/ipc";
import { EN } from "../locales/en";
import { TacticalBadge } from "./TacticalPrimitives";

interface RightInspectorDrawerProps {
  readonly isOpen: boolean;
  readonly onToggle: () => void;
  readonly selectedDevice: DiscoveredDeviceRecord | null;
  readonly onDeviceUpdated: (
    updated: DiscoveredDeviceRecord,
    eventMessage: string,
  ) => void;
}

const OVERRIDE_CATEGORIES: readonly DeviceCategory[] = [
  "workstation",
  "mobile",
  "ioT",
  "mediaConsole",
  "printer",
  "gateway",
  "unknown",
];

function formatShortTimestamp(iso: string): string {
  return iso.length >= 19 ? `${iso.slice(0, 10)} ${iso.slice(11, 19)}` : iso;
}

function severityTone(
  severity: PortRiskSeverity,
): "cyan" | "amber" | "crimson" {
  switch (severity) {
    case "critical":
    case "high":
      return "crimson";
    case "medium":
      return "amber";
    case "low":
      return "cyan";
  }
}

function summarizeDevicePortRisk(ports: readonly OpenPortFinding[]): {
  readonly label: string;
  readonly tone: "green" | "cyan" | "amber" | "crimson";
} {
  if (ports.some((p) => p.severity === "critical")) {
    return { label: EN.inspector.riskBadges.critical, tone: "crimson" };
  }
  if (ports.some((p) => p.severity === "high")) {
    return { label: EN.inspector.riskBadges.high, tone: "crimson" };
  }
  if (ports.some((p) => p.severity === "medium")) {
    return { label: EN.inspector.riskBadges.medium, tone: "amber" };
  }
  if (ports.length > 0) {
    return { label: EN.inspector.riskBadges.low, tone: "cyan" };
  }
  return { label: EN.inspector.riskBadges.clean, tone: "green" };
}

export function RightInspectorDrawer({
  isOpen,
  onToggle,
  selectedDevice,
  onDeviceUpdated,
}: RightInspectorDrawerProps): ReactNode {
  const [nickname, setNickname] = useState<string>("");
  const [roomGroup, setRoomGroup] = useState<string>("");
  const [customCategory, setCustomCategory] = useState<DeviceCategory | "auto">(
    "auto",
  );
  const [notes, setNotes] = useState<string>("");
  const [saving, setSaving] = useState<boolean>(false);
  const [pinging, setPinging] = useState<boolean>(false);
  const [saveNotice, setSaveNotice] = useState<string | null>(null);
  const [errorText, setErrorText] = useState<string | null>(null);

  useEffect(() => {
    if (selectedDevice !== null) {
      setNickname(selectedDevice.nickname ?? "");
      setRoomGroup(selectedDevice.roomGroup ?? "");
      setCustomCategory(selectedDevice.customCategory ?? "auto");
      setNotes(selectedDevice.notes ?? "");
      setSaveNotice(null);
      setErrorText(null);
    }
  }, [selectedDevice]);

  if (!isOpen) {
    return (
      <aside className="flex w-[32px] shrink-0 flex-col items-center border-l border-[#1E2A35] bg-[#0C1014] py-2">
        <button
          type="button"
          onClick={onToggle}
          title={EN.shellControls.openInspector}
          aria-label={EN.shellControls.openInspector}
          className="border border-[#1E2A35] bg-[#11171D] px-1 py-2 font-mono-tech text-[10px] text-[#8FA3B8] hover:border-[#00E5FF] hover:text-[#00E5FF] focus:outline-none"
        >
          {EN.shellControls.bracketOpen}
        </button>
      </aside>
    );
  }

  const handlePingNow = async () => {
    if (selectedDevice === null) {
      return;
    }
    setErrorText(null);
    setPinging(true);
    const res = await pingDevice(selectedDevice.id);
    setPinging(false);

    if (res.ok) {
      onDeviceUpdated(
        res.data.updatedDevice,
        EN.bottomStrip.events.devicePinged,
      );
      return;
    }
    setErrorText(EN.ipc.errors[res.error.messageKey]);
  };

  const handleSaveMetadata = async (ev: FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    if (selectedDevice === null) {
      return;
    }
    setErrorText(null);
    setSaveNotice(null);
    setSaving(true);

    const res = await updateDeviceMetadata({
      deviceId: selectedDevice.id,
      nickname: nickname.trim().length > 0 ? nickname.trim() : null,
      roomGroup: roomGroup.trim().length > 0 ? roomGroup.trim() : null,
      customCategory: customCategory === "auto" ? null : customCategory,
      notes: notes.trim().length > 0 ? notes.trim() : null,
    });
    setSaving(false);

    if (res.ok) {
      setSaveNotice(EN.inspector.savedBanner);
      onDeviceUpdated(res.data, EN.bottomStrip.events.deviceUpdated);
      return;
    }

    setErrorText(EN.ipc.errors[res.error.messageKey]);
  };

  const portRiskSummary =
    selectedDevice !== null
      ? summarizeDevicePortRisk(selectedDevice.openPorts)
      : null;

  return (
    <aside className="flex w-[312px] shrink-0 flex-col justify-between border-l border-[#1E2A35] bg-[#0C1014]">
      <div className="hud-scrollbar flex min-h-0 flex-1 flex-col overflow-y-auto">
        <div className="flex h-[34px] shrink-0 items-center justify-between border-b border-[#1E2A35] bg-[#11171D] px-3">
          <div className="flex items-center gap-2">
            <span className="font-hud text-[12px] font-semibold text-[#E6EEF6]">
              {EN.inspector.title}
            </span>
            {selectedDevice === null ? (
              <TacticalBadge label={EN.inspector.badgeIdle} tone="neutral" />
            ) : (
              <TacticalBadge
                label={
                  selectedDevice.isOnline
                    ? EN.inspector.badgeOnline
                    : EN.inspector.badgeOffline
                }
                tone={selectedDevice.isOnline ? "green" : "neutral"}
              />
            )}
          </div>
          <button
            type="button"
            onClick={onToggle}
            className="text-[11px] text-[#8FA3B8] hover:text-[#00E5FF] focus:outline-none"
          >
            {EN.shellControls.closeInspector}
          </button>
        </div>

        {selectedDevice === null ? (
          <div className="p-3.5">
            <div className="border border-[#1E2A35] bg-[#06080A] p-3">
              <div className="font-hud text-[13px] font-semibold text-[#E6EEF6]">
                {EN.inspector.noSelectionTitle}
              </div>
              <p className="mt-1.5 text-[12px] leading-relaxed text-[#8FA3B8]">
                {EN.inspector.noSelectionBody}
              </p>
            </div>
          </div>
        ) : (
          <div className="space-y-4 p-3.5">
            <div className="border border-[#1E2A35] bg-[#06080A] p-3">
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <div className="truncate font-hud text-[14px] font-semibold text-[#E6EEF6]">
                    {selectedDevice.displayName}
                  </div>
                  <div className="mt-0.5 text-[11px] text-[#00E5FF]">
                    {EN.deviceCategories[selectedDevice.effectiveCategory]}
                  </div>
                </div>
                <button
                  type="button"
                  disabled={pinging}
                  onClick={() => void handlePingNow()}
                  className="shrink-0 border border-[#00E5FF]/60 bg-[#00E5FF]/10 px-2.5 py-1 font-hud text-[11px] font-medium text-[#00E5FF] transition-colors hover:bg-[#00E5FF]/20 disabled:opacity-50"
                >
                  {pinging ? EN.inspector.pingingButton : EN.inspector.pingButton}
                </button>
              </div>
              {portRiskSummary !== null ? (
                <div className="mt-2.5 border-t border-[#1E2A35] pt-2">
                  <TacticalBadge
                    label={portRiskSummary.label}
                    tone={portRiskSummary.tone}
                  />
                </div>
              ) : null}
            </div>

            {errorText !== null ? (
              <div className="border border-[#FF2A4B]/50 bg-[#FF2A4B]/10 px-2.5 py-1.5 text-[11px] text-[#FF2A4B]">
                {errorText}
              </div>
            ) : null}

            <div>
              <div className="mb-1.5 text-[11px] font-medium text-[#7B90A4]">
                {EN.inspector.fieldsHeader}
              </div>
              <div className="divide-y divide-[#1E2A35] border border-[#1E2A35] bg-[#11171D]">
                <div className="flex items-center justify-between px-2.5 py-1.5">
                  <span className="text-[11px] text-[#8FA3B8]">
                    {EN.inspector.labels.ipv4}
                  </span>
                  <span className="font-mono-tech text-[11px] text-[#00E5FF]">
                    {selectedDevice.ipv4Address}
                  </span>
                </div>
                <div className="flex items-center justify-between px-2.5 py-1.5">
                  <span className="text-[11px] text-[#8FA3B8]">
                    {EN.inspector.labels.mac}
                  </span>
                  <span className="font-mono-tech text-[11px] text-[#C8D6E5]">
                    {selectedDevice.macAddress}
                  </span>
                </div>
                <div className="flex items-center justify-between px-2.5 py-1.5">
                  <span className="text-[11px] text-[#8FA3B8]">
                    {EN.inspector.labels.vendor}
                  </span>
                  <span className="text-[11px] text-[#E6EEF6]">
                    {selectedDevice.vendorOui ?? EN.inspector.labels.notReported}
                  </span>
                </div>
                <div className="flex items-center justify-between px-2.5 py-1.5">
                  <span className="text-[11px] text-[#8FA3B8]">
                    {EN.inspector.labels.hostname}
                  </span>
                  <span className="truncate pl-2 text-[11px] text-[#C8D6E5]">
                    {selectedDevice.hostname ?? EN.inspector.labels.notReported}
                  </span>
                </div>
                {selectedDevice.upnpModel !== null ? (
                  <div className="flex items-center justify-between px-2.5 py-1.5">
                    <span className="text-[11px] text-[#8FA3B8]">
                      {EN.inspector.labels.model}
                    </span>
                    <span className="truncate pl-2 text-[11px] text-[#C8D6E5]">
                      {selectedDevice.upnpModel}
                    </span>
                  </div>
                ) : null}
                <div className="flex items-center justify-between px-2.5 py-1.5">
                  <span className="text-[11px] text-[#8FA3B8]">
                    {EN.inspector.labels.latency}
                  </span>
                  <span className="font-mono-tech text-[11px] text-[#10B981]">
                    {selectedDevice.latencyMs !== null
                      ? `${selectedDevice.latencyMs} ${EN.topologyView.latencyUnit}`
                      : EN.inspector.labels.notReported}
                  </span>
                </div>
                <div className="flex items-center justify-between px-2.5 py-1.5">
                  <span className="text-[11px] text-[#8FA3B8]">
                    {EN.inspector.labels.firstSeen}
                  </span>
                  <span className="font-mono-tech text-[10px] text-[#8FA3B8]">
                    {formatShortTimestamp(selectedDevice.firstSeenUtc)}
                  </span>
                </div>
                <div className="flex items-center justify-between px-2.5 py-1.5">
                  <span className="text-[11px] text-[#8FA3B8]">
                    {EN.inspector.labels.lastSeen}
                  </span>
                  <span className="font-mono-tech text-[10px] text-[#8FA3B8]">
                    {formatShortTimestamp(selectedDevice.lastSeenUtc)}
                  </span>
                </div>
              </div>
            </div>

            <div>
              <div className="mb-1.5 text-[11px] font-medium text-[#7B90A4]">
                {EN.inspector.labels.openPorts}
              </div>
              {selectedDevice.openPorts.length === 0 ? (
                <div className="border border-[#1E2A35] bg-[#11171D] px-2.5 py-2 text-[11px] text-[#6E8296]">
                  {EN.inspector.labels.noOpenPorts}
                </div>
              ) : (
                <div className="divide-y divide-[#1E2A35] border border-[#1E2A35] bg-[#11171D]">
                  {selectedDevice.openPorts.map((finding) => (
                    <div key={finding.port} className="px-2.5 py-1.5">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono-tech text-[11px] font-medium text-[#E6EEF6]">
                          TCP/{finding.port} {finding.serviceName}
                        </span>
                        <TacticalBadge
                          label={EN.severities[finding.severity]}
                          tone={severityTone(finding.severity)}
                        />
                      </div>
                      <p className="mt-0.5 text-[10px] text-[#8FA3B8]">
                        {finding.riskSummary}
                      </p>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div>
              <div className="mb-1.5 text-[11px] font-medium text-[#7B90A4]">
                {EN.inspector.labels.services}
              </div>
              {selectedDevice.services.length === 0 ? (
                <div className="border border-[#1E2A35] bg-[#11171D] px-2.5 py-2 text-[11px] text-[#6E8296]">
                  {EN.inspector.labels.noServices}
                </div>
              ) : (
                <div className="flex flex-wrap gap-1.5 border border-[#1E2A35] bg-[#11171D] p-2">
                  {selectedDevice.services.map((svc) => (
                    <TacticalBadge key={svc} label={svc} tone="cyan" />
                  ))}
                </div>
              )}
            </div>

            <form
              onSubmit={(ev) => void handleSaveMetadata(ev)}
              className="space-y-2.5 border-t border-[#1E2A35] pt-3"
            >
              <div className="text-[11px] font-medium text-[#7B90A4]">
                {EN.inspector.editHeader}
              </div>

              {saveNotice !== null ? (
                <div className="border border-[#10B981]/50 bg-[#10B981]/10 px-2.5 py-1.5 text-[11px] text-[#10B981]">
                  {saveNotice}
                </div>
              ) : null}

              <div>
                <label className="block text-[11px] text-[#C8D6E5]">
                  {EN.inspector.nicknameLabel}
                </label>
                <input
                  type="text"
                  value={nickname}
                  onChange={(e) => setNickname(e.target.value)}
                  placeholder={EN.inspector.nicknamePlaceholder}
                  maxLength={48}
                  className="mt-1 w-full border border-[#1E2A35] bg-[#11171D] px-2.5 py-1.5 text-[12px] text-[#E6EEF6] placeholder-[#526577] focus:border-[#00E5FF] focus:outline-none"
                />
              </div>

              <div>
                <label className="block text-[11px] text-[#C8D6E5]">
                  {EN.inspector.roomLabel}
                </label>
                <select
                  value={roomGroup}
                  onChange={(e) => setRoomGroup(e.target.value)}
                  className="mt-1 w-full border border-[#1E2A35] bg-[#11171D] px-2.5 py-1.5 text-[12px] text-[#E6EEF6] focus:border-[#00E5FF] focus:outline-none"
                >
                  <option value="">{EN.inspector.roomNone}</option>
                  {EN.roomPresets.map((room) => (
                    <option key={room} value={room}>
                      {room}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-[11px] text-[#C8D6E5]">
                  {EN.inspector.categoryLabel}
                </label>
                <select
                  value={customCategory}
                  onChange={(e) =>
                    setCustomCategory(
                      e.target.value as DeviceCategory | "auto",
                    )
                  }
                  className="mt-1 w-full border border-[#1E2A35] bg-[#11171D] px-2.5 py-1.5 text-[12px] text-[#E6EEF6] focus:border-[#00E5FF] focus:outline-none"
                >
                  <option value="auto">
                    {EN.inspector.categoryAutoPrefix} (
                    {EN.deviceCategories[selectedDevice.autoCategory]})
                  </option>
                  {OVERRIDE_CATEGORIES.map((cat) => (
                    <option key={cat} value={cat}>
                      {EN.deviceCategories[cat]}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-[11px] text-[#C8D6E5]">
                  {EN.inspector.notesLabel}
                </label>
                <textarea
                  rows={2}
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder={EN.inspector.notesPlaceholder}
                  maxLength={240}
                  className="mt-1 w-full resize-none border border-[#1E2A35] bg-[#11171D] px-2.5 py-1.5 text-[12px] text-[#E6EEF6] placeholder-[#526577] focus:border-[#00E5FF] focus:outline-none"
                />
              </div>

              <button
                type="submit"
                disabled={saving}
                className="w-full border border-[#00E5FF]/60 bg-[#00E5FF]/15 py-1.5 font-hud text-[12px] font-semibold text-[#00E5FF] transition-colors hover:bg-[#00E5FF]/25 disabled:opacity-50"
              >
                {saving ? EN.inspector.savingButton : EN.inspector.saveButton}
              </button>
            </form>
          </div>
        )}
      </div>

      <div className="flex shrink-0 items-center justify-between border-t border-[#1E2A35] bg-[#11171D] px-3 py-2">
        <span className="text-[11px] text-[#7B90A4]">
          {EN.inspector.footerLabel}
        </span>
        <span className="font-mono-tech text-[10px] text-[#10B981]">
          {EN.inspector.footerValue}
        </span>
      </div>
    </aside>
  );
}
