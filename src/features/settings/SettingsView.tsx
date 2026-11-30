import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { StepUpModal } from "../../components/StepUpModal";
import {
  CornerFramePanel,
  TacticalBadge,
} from "../../components/TacticalPrimitives";
import {
  clearRuleSandboxLock,
  refreshNetworkPosture,
  revokeTrustedNetwork,
  trustCurrentNetwork,
  updateAppSettings,
  wipeLocalData,
  type BootstrapStateResponse,
  type ReauthCredential,
  type SanitizedIpcError,
  type SecurityOverviewResponse,
} from "../../lib/ipc";
import { EN } from "../../locales/en";

interface SettingsViewProps {
  readonly bootstrap: BootstrapStateResponse;
  readonly overview: SecurityOverviewResponse | null;
  readonly onOverviewUpdated: (
    next: SecurityOverviewResponse,
    eventMessage?: string,
  ) => void;
}

function formatShortUtc(iso: string): string {
  return iso.length >= 19 ? `${iso.slice(0, 10)} ${iso.slice(11, 19)} UTC` : iso;
}

export function SettingsView({
  bootstrap,
  overview,
  onOverviewUpdated,
}: SettingsViewProps): ReactNode {
  const helloAvailable = bootstrap.sessionStatus.windowsHello === "available";
  const net = overview?.liveNetwork ?? bootstrap.liveNetwork;

  const [nickname, setNickname] = useState<string>("");
  const [enrollAuthMode, setEnrollAuthMode] = useState<"windowsHello" | "pin">(
    helloAvailable ? "windowsHello" : "pin",
  );
  const [enrollPin, setEnrollPin] = useState<string>("");
  const [enrollBusy, setEnrollBusy] = useState<boolean>(false);
  const [enrollError, setEnrollError] = useState<string | null>(null);

  const [retentionDays, setRetentionDays] = useState<number>(
    overview?.settings.retentionDays ?? 14,
  );
  const [idleMinutes, setIdleMinutes] = useState<number>(
    overview?.settings.idleTimeoutMinutes ?? 15,
  );
  const [prefsBusy, setPrefsBusy] = useState<boolean>(false);
  const [prefsNotice, setPrefsNotice] = useState<string | null>(null);
  const [prefsError, setPrefsError] = useState<string | null>(null);

  const [wipeToken, setWipeToken] = useState<string>("");
  const [wipeAuthMode, setWipeAuthMode] = useState<"windowsHello" | "pin">(
    helloAvailable ? "windowsHello" : "pin",
  );
  const [wipePin, setWipePin] = useState<string>("");
  const [wipeBusy, setWipeBusy] = useState<boolean>(false);
  const [wipeNotice, setWipeNotice] = useState<string | null>(null);
  const [wipeError, setWipeError] = useState<string | null>(null);

  const [pendingStepUp, setPendingStepUp] = useState<
    | {
        readonly kind: "revoke";
        readonly networkId: string;
        readonly nickname: string;
      }
    | { readonly kind: "unlockSandbox" }
    | null
  >(null);
  const [stepUpBusy, setStepUpBusy] = useState<boolean>(false);
  const [stepUpError, setStepUpError] = useState<SanitizedIpcError | null>(
    null,
  );

  useEffect(() => {
    if (overview !== null) {
      setRetentionDays(overview.settings.retentionDays);
      setIdleMinutes(overview.settings.idleTimeoutMinutes);
    }
  }, [overview]);

  const handleRefresh = async () => {
    const res = await refreshNetworkPosture();
    if (res.ok) {
      onOverviewUpdated(res.data);
    }
  };

  const handleEnrollSubmit = async (ev: FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    setEnrollError(null);
    setEnrollBusy(true);

    const credential: ReauthCredential =
      enrollAuthMode === "windowsHello"
        ? { method: "windowsHello" }
        : { method: "pin", pin: enrollPin };

    const res = await trustCurrentNetwork(nickname, credential);
    setEnrollBusy(false);

    if (res.ok) {
      setNickname("");
      setEnrollPin("");
      onOverviewUpdated(res.data, EN.bottomStrip.events.networkEnrolled);
      return;
    }

    setEnrollPin("");
    setEnrollError(EN.ipc.errors[res.error.messageKey]);
  };

  const handleRevoke = (networkId: string, networkNickname: string) => {
    setEnrollError(null);
    setStepUpError(null);
    setPendingStepUp({
      kind: "revoke",
      networkId,
      nickname: networkNickname,
    });
  };

  const handleOpenUnlockSandboxModal = () => {
    setEnrollError(null);
    setStepUpError(null);
    setPendingStepUp({ kind: "unlockSandbox" });
  };

  const handleConfirmStepUp = async (credential: ReauthCredential) => {
    if (pendingStepUp === null) {
      return;
    }
    setStepUpError(null);
    setStepUpBusy(true);

    if (pendingStepUp.kind === "revoke") {
      const res = await revokeTrustedNetwork(
        pendingStepUp.networkId,
        credential,
      );
      setStepUpBusy(false);
      if (res.ok) {
        setPendingStepUp(null);
        onOverviewUpdated(res.data, EN.bottomStrip.events.networkRevoked);
        return;
      }
      setStepUpError(res.error);
      return;
    }

    const res = await clearRuleSandboxLock(credential);
    setStepUpBusy(false);
    if (res.ok) {
      setPendingStepUp(null);
      onOverviewUpdated(res.data, EN.bottomStrip.events.ruleSandboxUnlocked);
      return;
    }
    setStepUpError(res.error);
  };

  const handleSavePreferences = async (ev: FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    setPrefsError(null);
    setPrefsNotice(null);
    setPrefsBusy(true);

    const res = await updateAppSettings(retentionDays, idleMinutes);
    setPrefsBusy(false);

    if (res.ok) {
      setPrefsNotice(EN.settingsView.preferencesSavedBanner);
      onOverviewUpdated(res.data, EN.bottomStrip.events.preferencesSaved);
      return;
    }

    setPrefsError(EN.ipc.errors[res.error.messageKey]);
  };

  const handleWipeSubmit = async (ev: FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    setWipeError(null);
    setWipeNotice(null);
    setWipeBusy(true);

    const credential: ReauthCredential =
      wipeAuthMode === "windowsHello"
        ? { method: "windowsHello" }
        : { method: "pin", pin: wipePin };

    const res = await wipeLocalData(wipeToken, credential);
    setWipeBusy(false);

    if (res.ok) {
      setWipeToken("");
      setWipePin("");
      setWipeNotice(EN.settingsView.wipeSuccessBanner);
      onOverviewUpdated(res.data, EN.bottomStrip.events.localDataWiped);
      return;
    }

    setWipePin("");
    setWipeError(EN.ipc.errors[res.error.messageKey]);
  };

  const isTrusted =
    (overview?.trustPosture ?? bootstrap.trustPosture) === "trustedHome";
  const isSandboxLockedByRule =
    overview?.sandboxLockedByRule ?? bootstrap.sandboxLockedByRule;

  return (
    <div className="space-y-4 p-4">
      <div className="flex flex-wrap items-center justify-between gap-3 border border-[#1E2A35] bg-[#0C1014] px-4 py-3">
        <div>
          <h1 className="font-hud text-[17px] font-semibold text-[#E6EEF6]">
            {EN.settingsView.title}
          </h1>
          <p className="text-[12px] text-[#8FA3B8]">{EN.settingsView.subtitle}</p>
        </div>
        <button
          type="button"
          onClick={() => void handleRefresh()}
          className="border border-[#1E2A35] bg-[#11171D] px-3 py-1.5 text-[12px] text-[#C8D6E5] transition-colors hover:border-[#00E5FF] hover:text-[#00E5FF] focus:outline-none"
        >
          {EN.settingsView.refreshButton}
        </button>
      </div>

      {isSandboxLockedByRule ? (
        <div className="flex flex-wrap items-center justify-between gap-3 border border-[#FFB000] bg-[#1F1605] px-4 py-3">
          <div>
            <div className="font-hud text-[13px] font-semibold text-[#FFB000]">
              {EN.settingsView.ruleSandboxBannerTitle}
            </div>
            <p className="mt-0.5 text-[12px] text-[#D8B467]">
              {EN.settingsView.ruleSandboxBannerBody}
            </p>
          </div>
          <button
            type="button"
            onClick={handleOpenUnlockSandboxModal}
            className="border border-[#FFB000] bg-[#0C1014] px-3.5 py-1.5 font-hud text-[12px] font-semibold text-[#FFB000] transition-colors hover:bg-[#2E2108]"
          >
            {EN.settingsView.unlockRuleSandboxButton}
          </button>
        </div>
      ) : null}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <CornerFramePanel className="space-y-4 p-4 xl:col-span-7">
          <div className="flex items-center justify-between border-b border-[#1E2A35] pb-2.5">
            <h2 className="font-hud text-[14px] font-semibold text-[#E6EEF6]">
              {EN.settingsView.currentNetworkTitle}
            </h2>
            <TacticalBadge
              label={
                isTrusted
                  ? EN.topBar.posture.trustedHome
                  : EN.topBar.posture.passiveSandbox
              }
              tone={isTrusted ? "green" : "amber"}
            />
          </div>

          <div className="divide-y divide-[#1E2A35] border border-[#1E2A35] bg-[#11171D]">
            <div className="flex items-center justify-between px-3 py-2">
              <span className="text-[12px] text-[#8FA3B8]">
                {EN.settingsView.labels.profileName}
              </span>
              <span className="text-[12px] font-medium text-[#E6EEF6]">
                {net?.networkProfileName ?? EN.settingsView.labels.none}
              </span>
            </div>
            <div className="flex items-center justify-between px-3 py-2">
              <span className="text-[12px] text-[#8FA3B8]">
                {EN.settingsView.labels.interfaceName}
              </span>
              <span className="text-[12px] text-[#C8D6E5]">
                {net !== null
                  ? `${net.interfaceName} (${EN.adapterKinds[net.adapterKind]})`
                  : EN.settingsView.labels.none}
              </span>
            </div>
            <div className="flex items-center justify-between px-3 py-2">
              <span className="text-[12px] text-[#8FA3B8]">
                {EN.settingsView.labels.category}
              </span>
              <TacticalBadge
                label={
                  net !== null
                    ? EN.networkCategories[net.networkCategory]
                    : EN.networkCategories.unknown
                }
                tone={
                  net?.networkCategory === "private" ||
                  net?.networkCategory === "domainAuthenticated"
                    ? "green"
                    : "amber"
                }
              />
            </div>
            <div className="flex items-center justify-between px-3 py-2">
              <span className="text-[12px] text-[#8FA3B8]">
                {EN.settingsView.labels.subnetPrefix}
              </span>
              <span className="font-mono-tech text-[11px] text-[#00E5FF]">
                {net?.subnetPrefix ?? EN.settingsView.labels.none}
              </span>
            </div>
            <div className="flex items-center justify-between px-3 py-2">
              <span className="text-[12px] text-[#8FA3B8]">
                {EN.settingsView.labels.gatewayIpv4}
              </span>
              <span className="font-mono-tech text-[11px] text-[#C8D6E5]">
                {net?.gatewayIpv4 ?? EN.settingsView.labels.none}
              </span>
            </div>
            <div className="flex items-center justify-between px-3 py-2">
              <span className="text-[12px] text-[#8FA3B8]">
                {EN.settingsView.labels.gatewayMac}
              </span>
              <span className="font-mono-tech text-[11px] text-[#C8D6E5]">
                {net?.gatewayMac ?? EN.settingsView.labels.none}
              </span>
            </div>
            {net?.wifiBssid !== null && net?.wifiBssid !== undefined ? (
              <div className="flex items-center justify-between px-3 py-2">
                <span className="text-[12px] text-[#8FA3B8]">
                  {EN.settingsView.labels.wifiBssid}
                </span>
                <span className="font-mono-tech text-[11px] text-[#C8D6E5]">
                  {net.wifiBssid}
                </span>
              </div>
            ) : null}
            <div className="flex items-center justify-between px-3 py-2">
              <span className="text-[12px] text-[#8FA3B8]">
                {EN.settingsView.labels.vpnDetected}
              </span>
              <TacticalBadge
                label={
                  net?.isVpnOrTunnel
                    ? EN.settingsView.labels.yes
                    : EN.settingsView.labels.no
                }
                tone={net?.isVpnOrTunnel ? "amber" : "neutral"}
              />
            </div>
          </div>

          <div className="border border-[#1E2A35] bg-[#06080A] p-3.5">
            <div className="font-hud text-[13px] font-semibold text-[#E6EEF6]">
              {EN.settingsView.enrollBoxTitle}
            </div>
            <p className="mt-1 text-[12px] leading-relaxed text-[#9FB1C4]">
              {net !== null
                ? EN.trustReasons[net.statusReason]
                : EN.trustReasons.noActiveAdapter}
            </p>

            {enrollError !== null ? (
              <div className="mt-2.5 border border-[#FF2A4B]/50 bg-[#FF2A4B]/10 px-3 py-2 text-[12px] text-[#FF2A4B]">
                {enrollError}
              </div>
            ) : null}

            {net?.statusReason === "enrolledTrustedHome" &&
            net.matchedTrustedNetworkName !== null ? (
              <div className="mt-3 flex items-center justify-between border border-[#10B981]/45 bg-[#10B981]/10 px-3 py-2">
                <span className="text-[12px] text-[#10B981]">
                  {EN.settingsView.enrolledActiveNotice}{" "}
                  <strong>{net.matchedTrustedNetworkName}</strong>
                </span>
                <TacticalBadge
                  label={EN.settingsView.activeMatchBadge}
                  tone="green"
                />
              </div>
            ) : net?.eligibleForTrustEnrollment ? (
              <form
                onSubmit={(ev) => void handleEnrollSubmit(ev)}
                className="mt-3 space-y-3 border-t border-[#1E2A35] pt-3"
              >
                <p className="text-[11px] text-[#8FA3B8]">
                  {EN.settingsView.enrollBoxDescription}
                </p>
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <label className="block text-[11px] font-medium text-[#C8D6E5]">
                      {EN.settingsView.nicknameLabel}
                    </label>
                    <input
                      type="text"
                      value={nickname}
                      onChange={(e) => setNickname(e.target.value)}
                      placeholder={EN.settingsView.nicknamePlaceholder}
                      maxLength={48}
                      className="mt-1 w-full border border-[#1E2A35] bg-[#11171D] px-2.5 py-1.5 text-[12px] text-[#E6EEF6] placeholder-[#526577] focus:border-[#00E5FF] focus:outline-none"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] font-medium text-[#C8D6E5]">
                      {EN.settingsView.reauthMethodLabel}
                    </label>
                    <select
                      value={enrollAuthMode}
                      onChange={(e) =>
                        setEnrollAuthMode(
                          e.target.value === "windowsHello"
                            ? "windowsHello"
                            : "pin",
                        )
                      }
                      className="mt-1 w-full border border-[#1E2A35] bg-[#11171D] px-2.5 py-1.5 text-[12px] text-[#E6EEF6] focus:border-[#00E5FF] focus:outline-none"
                    >
                      {helloAvailable ? (
                        <option value="windowsHello">
                          {EN.settingsView.useWindowsHello}
                        </option>
                      ) : null}
                      <option value="pin">{EN.settingsView.useSecurityPin}</option>
                    </select>
                  </div>
                </div>

                {enrollAuthMode === "pin" ? (
                  <input
                    type="password"
                    value={enrollPin}
                    onChange={(e) => setEnrollPin(e.target.value)}
                    placeholder={EN.settingsView.reauthPinPlaceholder}
                    maxLength={12}
                    className="w-full border border-[#1E2A35] bg-[#11171D] px-2.5 py-1.5 font-mono-tech text-[12px] text-[#E6EEF6] placeholder-[#526577] focus:border-[#00E5FF] focus:outline-none"
                  />
                ) : null}

                <button
                  type="submit"
                  disabled={
                    enrollBusy ||
                    nickname.trim().length < 2 ||
                    (enrollAuthMode === "pin" && enrollPin.length < 6)
                  }
                  className="border border-[#00E5FF] bg-[#00E5FF]/15 px-3.5 py-1.5 font-hud text-[12px] font-semibold text-[#00E5FF] transition-colors hover:bg-[#00E5FF]/25 disabled:opacity-45"
                >
                  {enrollBusy
                    ? EN.settingsView.enrollingButton
                    : EN.settingsView.enrollSubmitButton}
                </button>
              </form>
            ) : null}
          </div>
        </CornerFramePanel>

        <div className="space-y-4 xl:col-span-5">
          <CornerFramePanel className="p-4">
            <h2 className="border-b border-[#1E2A35] pb-2.5 font-hud text-[14px] font-semibold text-[#E6EEF6]">
              {EN.settingsView.trustedListTitle}
            </h2>
            {overview === null || overview.trustedNetworks.length === 0 ? (
              <p className="mt-3 text-[12px] text-[#8FA3B8]">
                {EN.settingsView.trustedListEmpty}
              </p>
            ) : (
              <div className="mt-3 divide-y divide-[#1E2A35] border border-[#1E2A35] bg-[#11171D]">
                {overview.trustedNetworks.map((item) => {
                  const isCurrent =
                    net?.matchedTrustedNetworkId === item.id;
                  return (
                    <div
                      key={item.id}
                      className="flex items-center justify-between gap-2 px-3 py-2.5"
                    >
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="truncate font-hud text-[13px] font-medium text-[#E6EEF6]">
                            {item.nickname}
                          </span>
                          {isCurrent ? (
                            <TacticalBadge
                              label={EN.settingsView.activeMatchBadge}
                              tone="green"
                            />
                          ) : null}
                        </div>
                        <div className="mt-0.5 font-mono-tech text-[10px] text-[#7B90A4]">
                          {item.subnetPrefix} {EN.shellControls.dotSeparator}{" "}
                          {item.gatewayMac}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => handleRevoke(item.id, item.nickname)}
                        className="shrink-0 border border-[#FF2A4B]/50 bg-[#FF2A4B]/10 px-2.5 py-1 text-[11px] font-medium text-[#FF2A4B] transition-colors hover:bg-[#FF2A4B]/20"
                      >
                        {EN.settingsView.revokeButton}
                      </button>
                    </div>
                  );
                })}
              </div>
            )}
          </CornerFramePanel>

          <CornerFramePanel className="p-4">
            <h2 className="border-b border-[#1E2A35] pb-2.5 font-hud text-[14px] font-semibold text-[#E6EEF6]">
              {EN.settingsView.preferencesTitle}
            </h2>
            <form
              onSubmit={(ev) => void handleSavePreferences(ev)}
              className="mt-3 space-y-3"
            >
              {prefsNotice !== null ? (
                <div className="border border-[#10B981]/50 bg-[#10B981]/10 px-3 py-1.5 text-[12px] text-[#10B981]">
                  {prefsNotice}
                </div>
              ) : null}
              {prefsError !== null ? (
                <div className="border border-[#FF2A4B]/50 bg-[#FF2A4B]/10 px-3 py-1.5 text-[12px] text-[#FF2A4B]">
                  {prefsError}
                </div>
              ) : null}

              <div>
                <label className="block text-[12px] text-[#C8D6E5]">
                  {EN.settingsView.retentionLabel}
                </label>
                <input
                  type="number"
                  min={7}
                  max={90}
                  value={retentionDays}
                  onChange={(e) => setRetentionDays(Number(e.target.value))}
                  className="mt-1 w-full border border-[#1E2A35] bg-[#11171D] px-2.5 py-1.5 font-mono-tech text-[12px] text-[#E6EEF6] focus:border-[#00E5FF] focus:outline-none"
                />
              </div>

              <div>
                <label className="block text-[12px] text-[#C8D6E5]">
                  {EN.settingsView.idleTimeoutLabel}
                </label>
                <input
                  type="number"
                  min={1}
                  max={120}
                  value={idleMinutes}
                  onChange={(e) => setIdleMinutes(Number(e.target.value))}
                  className="mt-1 w-full border border-[#1E2A35] bg-[#11171D] px-2.5 py-1.5 font-mono-tech text-[12px] text-[#E6EEF6] focus:border-[#00E5FF] focus:outline-none"
                />
              </div>

              <button
                type="submit"
                disabled={prefsBusy}
                className="border border-[#00E5FF]/60 bg-[#00E5FF]/10 px-3.5 py-1.5 font-hud text-[12px] font-medium text-[#00E5FF] transition-colors hover:bg-[#00E5FF]/20 disabled:opacity-50"
              >
                {prefsBusy
                  ? EN.settingsView.savingPreferencesButton
                  : EN.settingsView.savePreferencesButton}
              </button>
            </form>
          </CornerFramePanel>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <CornerFramePanel className="p-4 xl:col-span-7">
          <h2 className="border-b border-[#1E2A35] pb-2.5 font-hud text-[14px] font-semibold text-[#E6EEF6]">
            {EN.settingsView.auditTitle}
          </h2>
          {overview === null || overview.recentAuditEntries.length === 0 ? (
            <p className="mt-3 text-[12px] text-[#8FA3B8]">
              {EN.settingsView.auditEmpty}
            </p>
          ) : (
            <div className="hud-scrollbar mt-3 max-h-[200px] divide-y divide-[#1E2A35] overflow-y-auto border border-[#1E2A35] bg-[#11171D]">
              {overview.recentAuditEntries.map((entry) => (
                <div key={entry.id} className="px-3 py-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono-tech text-[10px] text-[#00E5FF]">
                      {entry.eventType}
                    </span>
                    <span className="font-mono-tech text-[10px] text-[#6E8296]">
                      {formatShortUtc(entry.timestampUtc)}
                    </span>
                  </div>
                  <p className="mt-0.5 text-[12px] text-[#C8D6E5]">
                    {entry.summary}
                  </p>
                </div>
              ))}
            </div>
          )}
        </CornerFramePanel>

        <CornerFramePanel className="p-4 xl:col-span-5">
          <h2 className="border-b border-[#1E2A35] pb-2.5 font-hud text-[14px] font-semibold text-[#FF2A4B]">
            {EN.settingsView.wipeTitle}
          </h2>
          <p className="mt-2.5 text-[12px] leading-relaxed text-[#9FB1C4]">
            {EN.settingsView.wipeDescription}
          </p>

          <form
            onSubmit={(ev) => void handleWipeSubmit(ev)}
            className="mt-3 space-y-3"
          >
            {wipeNotice !== null ? (
              <div className="border border-[#10B981]/50 bg-[#10B981]/10 px-3 py-1.5 text-[12px] text-[#10B981]">
                {wipeNotice}
              </div>
            ) : null}
            {wipeError !== null ? (
              <div className="border border-[#FF2A4B]/50 bg-[#FF2A4B]/10 px-3 py-1.5 text-[12px] text-[#FF2A4B]">
                {wipeError}
              </div>
            ) : null}

            <div>
              <label className="block text-[11px] font-medium text-[#C8D6E5]">
                {EN.settingsView.wipeTokenLabel}
              </label>
              <input
                type="text"
                value={wipeToken}
                onChange={(e) => setWipeToken(e.target.value)}
                placeholder={EN.settingsView.wipeTokenPlaceholder}
                className="mt-1 w-full border border-[#1E2A35] bg-[#11171D] px-2.5 py-1.5 font-mono-tech text-[12px] text-[#E6EEF6] placeholder-[#526577] focus:border-[#FF2A4B] focus:outline-none"
              />
            </div>

            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <select
                value={wipeAuthMode}
                onChange={(e) =>
                  setWipeAuthMode(
                    e.target.value === "windowsHello" ? "windowsHello" : "pin",
                  )
                }
                className="border border-[#1E2A35] bg-[#11171D] px-2.5 py-1.5 text-[12px] text-[#E6EEF6] focus:border-[#FF2A4B] focus:outline-none"
              >
                {helloAvailable ? (
                  <option value="windowsHello">
                    {EN.settingsView.useWindowsHello}
                  </option>
                ) : null}
                <option value="pin">{EN.settingsView.useSecurityPin}</option>
              </select>

              {wipeAuthMode === "pin" ? (
                <input
                  type="password"
                  value={wipePin}
                  onChange={(e) => setWipePin(e.target.value)}
                  placeholder={EN.settingsView.wipePinPlaceholder}
                  maxLength={12}
                  className="border border-[#1E2A35] bg-[#11171D] px-2.5 py-1.5 font-mono-tech text-[12px] text-[#E6EEF6] placeholder-[#526577] focus:border-[#FF2A4B] focus:outline-none"
                />
              ) : null}
            </div>

            <button
              type="submit"
              disabled={
                wipeBusy ||
                wipeToken.trim() !== "WIPE-AEGIS-DATA" ||
                (wipeAuthMode === "pin" && wipePin.length < 6)
              }
              className="border border-[#FF2A4B] bg-[#FF2A4B]/15 px-3.5 py-1.5 font-hud text-[12px] font-semibold text-[#FF2A4B] transition-colors hover:bg-[#FF2A4B]/25 disabled:opacity-45"
            >
              {wipeBusy
                ? EN.settingsView.wipingButton
                : EN.settingsView.wipeButton}
            </button>
          </form>
        </CornerFramePanel>
      </div>

      <StepUpModal
        isOpen={pendingStepUp !== null}
        title={
          pendingStepUp?.kind === "revoke"
            ? EN.stepUpModal.revokeTrustTitle
            : EN.stepUpModal.unlockRuleSandboxTitle
        }
        description={
          pendingStepUp?.kind === "revoke"
            ? `${EN.stepUpModal.revokeTrustDescriptionPrefix} ${pendingStepUp.nickname}.`
            : EN.stepUpModal.unlockRuleSandboxDescription
        }
        confirmLabel={
          pendingStepUp?.kind === "unlockSandbox"
            ? EN.settingsView.unlockRuleSandboxButton
            : undefined
        }
        tone={pendingStepUp?.kind === "revoke" ? "crimson" : "amber"}
        windowsHelloAvailable={helloAvailable}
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
