import { useCallback, useEffect, useState, type ReactNode } from "react";
import {
  CornerFramePanel,
  TacticalBadge,
} from "../../components/TacticalPrimitives";
import {
  acknowledgeAlert,
  getRadarSnapshot,
  runSecurityAudit,
  type ArpConsistencyStatus,
  type BootstrapStateResponse,
  type PortRiskSeverity,
  type RadarSnapshotResponse,
} from "../../lib/ipc";
import { EN } from "../../locales/en";
import type { EventSeverity } from "../../types/navigation";

interface RadarViewProps {
  readonly bootstrap: BootstrapStateResponse;
  readonly onAppendEvent: (severity: EventSeverity, message: string) => void;
  readonly onOpenSettings: () => void;
}

function formatShortUtc(iso: string): string {
  return iso.length >= 19
    ? `${iso.slice(0, 10)} ${iso.slice(11, 19)} UTC`
    : iso;
}

function severityBadgeTone(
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

function arpStatusTone(
  status: ArpConsistencyStatus,
): "neutral" | "green" | "amber" | "crimson" {
  switch (status) {
    case "healthyVerified":
      return "green";
    case "pendingConfirmation":
      return "amber";
    case "anomalyConfirmed":
      return "crimson";
    case "standbySandbox":
      return "neutral";
  }
}

function ExposureScoreGauge({
  score,
}: {
  readonly score: number | null;
}): ReactNode {
  const radius = 44;
  const circumference = 2 * Math.PI * radius;
  const clamped = score === null ? 0 : Math.min(100, Math.max(0, score));
  const dashOffset = circumference - (clamped / 100) * circumference;

  const strokeColor =
    score === null
      ? "#2B3C4C"
      : score >= 85
        ? "#10B981"
        : score >= 60
          ? "#FFB000"
          : "#FF2A4B";

  return (
    <div className="relative flex h-[116px] w-[116px] shrink-0 items-center justify-center">
      <svg
        width="116"
        height="116"
        viewBox="0 0 116 116"
        className="-rotate-90"
        aria-hidden="true"
      >
        <circle
          cx="58"
          cy="58"
          r={radius}
          fill="none"
          stroke="#1E2A35"
          strokeWidth="8"
        />
        <circle
          cx="58"
          cy="58"
          r={radius}
          fill="none"
          stroke={strokeColor}
          strokeWidth="8"
          strokeDasharray={`${circumference} ${circumference}`}
          strokeDashoffset={dashOffset}
          strokeLinecap="butt"
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
        <span className="font-mono-tech text-[24px] font-bold text-[#E6EEF6]">
          {score === null ? "--" : score}
        </span>
        <span className="font-mono-tech text-[10px] text-[#7B90A4]">
          {EN.radarView.scoreOutOf}
        </span>
      </div>
    </div>
  );
}

export function RadarView({
  bootstrap,
  onAppendEvent,
  onOpenSettings,
}: RadarViewProps): ReactNode {
  const [radar, setRadar] = useState<RadarSnapshotResponse | null>(null);
  const [auditing, setAuditing] = useState<boolean>(false);
  const [ackingId, setAckingId] = useState<number | null>(null);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  const loadRadar = useCallback(async () => {
    if (bootstrap.sessionLockState !== "unlockedStandard") {
      return;
    }
    const res = await getRadarSnapshot();
    if (res.ok) {
      setRadar(res.data);
    }
  }, [bootstrap.sessionLockState]);

  useEffect(() => {
    void loadRadar();
  }, [loadRadar, bootstrap.trustPosture]);

  const handleRunAudit = async () => {
    setErrorBanner(null);
    setAuditing(true);
    onAppendEvent("cyan", EN.bottomStrip.events.securityAuditStarted);
    const res = await runSecurityAudit();
    setAuditing(false);

    if (res.ok) {
      setRadar(res.data);
      onAppendEvent("green", EN.bottomStrip.events.securityAuditCompleted);
      return;
    }
    setErrorBanner(EN.ipc.errors[res.error.messageKey]);
  };

  const handleAcknowledge = async (alertId: number) => {
    setErrorBanner(null);
    setAckingId(alertId);
    const res = await acknowledgeAlert(alertId);
    setAckingId(null);

    if (res.ok) {
      setRadar(res.data);
      onAppendEvent("cyan", EN.bottomStrip.events.alertAcknowledged);
      return;
    }
    setErrorBanner(EN.ipc.errors[res.error.messageKey]);
  };

  const isTrusted =
    (radar?.trustPosture ?? bootstrap.trustPosture) === "trustedHome";
  const arpStatus = radar?.arpStatus ?? "standbySandbox";
  const effectiveScore = radar?.exposureScore ?? bootstrap.securityScore;

  return (
    <div className="space-y-4 p-4">
      <div className="flex flex-wrap items-center justify-between gap-3 border border-[#1E2A35] bg-[#0C1014] px-4 py-3">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="font-hud text-[17px] font-semibold text-[#E6EEF6]">
              {EN.radarView.title}
            </h1>
            <TacticalBadge
              label={
                isTrusted
                  ? EN.topBar.posture.trustedHome
                  : EN.topBar.posture.passiveSandbox
              }
              tone={isTrusted ? "green" : "amber"}
            />
          </div>
          <p className="mt-0.5 text-[12px] text-[#8FA3B8]">
            {EN.radarView.subtitle}
          </p>
        </div>

        {isTrusted ? (
          <button
            type="button"
            disabled={auditing}
            onClick={() => void handleRunAudit()}
            className="border border-[#00E5FF] bg-[#00E5FF]/15 px-3.5 py-1.5 font-hud text-[12px] font-semibold text-[#00E5FF] transition-colors hover:bg-[#00E5FF]/25 disabled:opacity-50"
          >
            {auditing
              ? EN.radarView.runningAuditButton
              : EN.radarView.runAuditButton}
          </button>
        ) : (
          <button
            type="button"
            onClick={onOpenSettings}
            className="border border-[#FFB000]/70 bg-[#FFB000]/15 px-3.5 py-1.5 font-hud text-[12px] font-semibold text-[#FFB000] transition-colors hover:bg-[#FFB000]/25"
          >
            {EN.radarView.openSettingsButton}
          </button>
        )}
      </div>

      {!isTrusted ? (
        <div className="border border-[#FFB000]/45 bg-[#FFB000]/10 px-4 py-3">
          <div className="font-hud text-[13px] font-semibold text-[#FFB000]">
            {EN.radarView.sandboxBannerTitle}
          </div>
          <p className="mt-1 text-[12px] leading-relaxed text-[#D8E2EC]">
            {EN.radarView.sandboxBannerBody}
          </p>
        </div>
      ) : null}

      {errorBanner !== null ? (
        <div className="border border-[#FF2A4B]/55 bg-[#FF2A4B]/10 px-3.5 py-2 text-[12px] text-[#FF2A4B]">
          {errorBanner}
        </div>
      ) : null}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <CornerFramePanel className="p-4 xl:col-span-7">
          <div className="flex items-center justify-between border-b border-[#1E2A35] pb-2.5">
            <h2 className="font-hud text-[14px] font-semibold text-[#E6EEF6]">
              {EN.radarView.scoreCardTitle}
            </h2>
            {radar?.evaluatedAtUtc !== null &&
            radar?.evaluatedAtUtc !== undefined ? (
              <span className="font-mono-tech text-[10px] text-[#7B90A4]">
                {EN.radarView.lastEvaluatedPrefix}{" "}
                {formatShortUtc(radar.evaluatedAtUtc)}
              </span>
            ) : (
              <TacticalBadge
                label={EN.radarView.scoreNotEvaluated}
                tone="neutral"
              />
            )}
          </div>

          <div className="mt-4 flex flex-col items-start gap-4 sm:flex-row sm:items-center">
            <ExposureScoreGauge score={effectiveScore} />
            <div className="space-y-2">
              <p className="text-[12px] leading-relaxed text-[#9FB1C4]">
                {EN.radarView.honestScopeDisclaimer}
              </p>
            </div>
          </div>

          <div className="mt-4 border-t border-[#1E2A35] pt-3">
            <div className="mb-2 font-hud text-[12px] font-semibold text-[#C8D6E5]">
              {EN.radarView.deductionsTitle}
            </div>
            {effectiveScore === null ? (
              <div className="border border-[#1E2A35] bg-[#11171D] px-3 py-2 text-[12px] text-[#8FA3B8]">
                {EN.radarView.deductionsUnaudited}
              </div>
            ) : (radar?.deductions.length ?? 0) === 0 ? (
              <div className="border border-[#10B981]/40 bg-[#10B981]/10 px-3 py-2 text-[12px] text-[#10B981]">
                {EN.radarView.deductionsEmpty}
              </div>
            ) : (
              <div className="divide-y divide-[#1E2A35] border border-[#1E2A35] bg-[#11171D]">
                {radar?.deductions.map((item, idx) => (
                  <div
                    key={`${item.code}_${idx}`}
                    className="flex items-center justify-between gap-3 px-3 py-2"
                  >
                    <div className="min-w-0">
                      <div className="text-[12px] text-[#E6EEF6]">
                        {item.label}
                      </div>
                      <div className="font-mono-tech text-[10px] text-[#7B90A4]">
                        {item.affectedTarget}
                      </div>
                    </div>
                    <span className="shrink-0 font-mono-tech text-[12px] font-semibold text-[#FF2A4B]">
                      -{item.pointsDeducted} {EN.radarView.pointsUnit}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </CornerFramePanel>

        <CornerFramePanel className="p-4 xl:col-span-5">
          <div className="flex items-center justify-between border-b border-[#1E2A35] pb-2.5">
            <h2 className="font-hud text-[14px] font-semibold text-[#E6EEF6]">
              {EN.radarView.arpCardTitle}
            </h2>
            <TacticalBadge
              label={EN.radarView.arpStatuses[arpStatus]}
              tone={arpStatusTone(arpStatus)}
            />
          </div>

          <p className="mt-2.5 text-[11px] leading-relaxed text-[#8FA3B8]">
            {EN.radarView.arpMeshCaveat}
          </p>

          {(radar?.activeArpAnomalies.length ?? 0) > 0 ? (
            <div className="mt-3 space-y-2">
              {radar?.activeArpAnomalies.map((anomaly) => (
                <div
                  key={anomaly.signatureKey}
                  className="border border-[#FF2A4B]/55 bg-[#FF2A4B]/10 p-2.5 text-[12px] text-[#E6EEF6]"
                >
                  {anomaly.summary}
                </div>
              ))}
            </div>
          ) : null}

          <div className="mt-4 border-t border-[#1E2A35] pt-3">
            <div className="mb-2 font-hud text-[12px] font-semibold text-[#C8D6E5]">
              {EN.radarView.alertsTitle}
            </div>
            {radar === null || radar.alerts.length === 0 ? (
              <p className="text-[12px] text-[#7B90A4]">
                {EN.radarView.alertsEmpty}
              </p>
            ) : (
              <div className="hud-scrollbar max-h-[210px] divide-y divide-[#1E2A35] overflow-y-auto border border-[#1E2A35] bg-[#11171D]">
                {radar.alerts.map((alert) => (
                  <div key={alert.id} className="space-y-1.5 px-3 py-2">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5">
                        <TacticalBadge
                          label={EN.severities[alert.severity]}
                          tone={severityBadgeTone(alert.severity)}
                        />
                        <span className="font-mono-tech text-[10px] text-[#9FB1C4]">
                          {alert.alertKind}
                        </span>
                      </div>
                      {alert.acknowledged ? (
                        <TacticalBadge
                          label={EN.radarView.acknowledgedBadge}
                          tone="neutral"
                        />
                      ) : (
                        <button
                          type="button"
                          disabled={ackingId === alert.id}
                          onClick={() => void handleAcknowledge(alert.id)}
                          className="border border-[#00E5FF]/60 bg-[#00E5FF]/10 px-2 py-0.5 text-[10px] text-[#00E5FF] hover:bg-[#00E5FF]/20 disabled:opacity-50"
                        >
                          {EN.radarView.acknowledgeButton}
                        </button>
                      )}
                    </div>
                    <p className="text-[11px] leading-relaxed text-[#D8E2EC]">
                      {alert.summary}
                    </p>
                    <div className="font-mono-tech text-[10px] text-[#5D7285]">
                      {formatShortUtc(alert.createdAtUtc)}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </CornerFramePanel>
      </div>

      <CornerFramePanel className="p-4">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E2A35] pb-2.5">
          <div>
            <h2 className="font-hud text-[14px] font-semibold text-[#E6EEF6]">
              {EN.radarView.upnpCardTitle}
            </h2>
            <p className="text-[11px] text-[#8FA3B8]">
              {EN.radarView.upnpSubtitle}
            </p>
          </div>
          <TacticalBadge
            label={String(radar?.upnpMappings.length ?? 0)}
            tone={(radar?.upnpMappings.length ?? 0) > 0 ? "amber" : "green"}
          />
        </div>

        {radar === null || radar.upnpMappings.length === 0 ? (
          <p className="mt-3 text-[12px] text-[#8FA3B8]">
            {EN.radarView.upnpEmpty}
          </p>
        ) : (
          <div className="hud-scrollbar mt-3 overflow-x-auto border border-[#1E2A35] bg-[#06080A]">
            <table className="w-full border-collapse text-left text-[12px]">
              <thead>
                <tr className="border-b border-[#1E2A35] bg-[#11171D] font-hud text-[11px] uppercase tracking-[0.06em] text-[#8FA3B8]">
                  <th className="px-3 py-2">
                    {EN.radarView.upnpColumns.externalPort}
                  </th>
                  <th className="px-3 py-2">
                    {EN.radarView.upnpColumns.protocol}
                  </th>
                  <th className="px-3 py-2">
                    {EN.radarView.upnpColumns.internalTarget}
                  </th>
                  <th className="px-3 py-2">
                    {EN.radarView.upnpColumns.description}
                  </th>
                  <th className="px-3 py-2">
                    {EN.radarView.upnpColumns.lease}
                  </th>
                  <th className="px-3 py-2">
                    {EN.radarView.upnpColumns.status}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E2A35]">
                {radar.upnpMappings.map((m, idx) => (
                  <tr
                    key={`${m.protocol}_${m.externalPort}_${idx}`}
                    className="bg-[#0C1014]"
                  >
                    <td className="px-3 py-2 font-mono-tech text-[#FFB000]">
                      {m.externalPort}
                    </td>
                    <td className="px-3 py-2 font-mono-tech text-[#00E5FF]">
                      {m.protocol}
                    </td>
                    <td className="px-3 py-2 font-mono-tech text-[#E6EEF6]">
                      {m.internalClient}:{m.internalPort}
                    </td>
                    <td className="px-3 py-2 text-[#C8D6E5]">
                      {m.description}
                    </td>
                    <td className="px-3 py-2 font-mono-tech text-[11px] text-[#8FA3B8]">
                      {m.leaseDurationSeconds === 0
                        ? EN.radarView.upnpPermanentLease
                        : `${m.leaseDurationSeconds}${EN.radarView.upnpSecondsSuffix}`}
                    </td>
                    <td className="px-3 py-2">
                      <TacticalBadge
                        label={
                          m.enabled
                            ? EN.radarView.upnpEnabled
                            : EN.radarView.upnpDisabled
                        }
                        tone={m.enabled ? "amber" : "neutral"}
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </CornerFramePanel>

      <CornerFramePanel className="p-4">
        <div className="border-b border-[#1E2A35] pb-2.5">
          <h2 className="font-hud text-[14px] font-semibold text-[#E6EEF6]">
            {EN.radarView.hygieneCardTitle}
          </h2>
          <p className="text-[11px] text-[#8FA3B8]">
            {EN.radarView.hygieneSubtitle}
          </p>
        </div>

        <div className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-2">
          {(radar?.routerAdvisories ?? []).map((adv) => (
            <div
              key={adv.id}
              className="space-y-2 border border-[#1E2A35] bg-[#11171D] p-3.5"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <TacticalBadge
                  label={EN.severities[adv.priority]}
                  tone={severityBadgeTone(adv.priority)}
                />
                <TacticalBadge
                  label={
                    adv.detectedLocally
                      ? EN.radarView.detectedLocallyBadge
                      : EN.radarView.generalBestPracticeBadge
                  }
                  tone={adv.detectedLocally ? "amber" : "neutral"}
                />
              </div>
              <div className="font-hud text-[13px] font-semibold text-[#E6EEF6]">
                {adv.title}
              </div>
              <p className="text-[12px] leading-relaxed text-[#9FB1C4]">
                {adv.recommendation}
              </p>
            </div>
          ))}
        </div>
      </CornerFramePanel>
    </div>
  );
}
