import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import {
  initializeVault,
  resetCorruptedVault,
  unlockSessionWithPin,
  unlockSessionWithWindowsHello,
  type BootstrapStateResponse,
  type SanitizedIpcError,
} from "../lib/ipc";
import { EN } from "../locales/en";
import { LockIcon } from "./HudIcons";
import { CornerFramePanel, TacticalBadge } from "./TacticalPrimitives";

interface SessionLockOverlayProps {
  readonly bootstrap: BootstrapStateResponse;
  readonly onBootstrapUpdated: (
    next: BootstrapStateResponse,
    eventMessage: string,
  ) => void;
}

export function SessionLockOverlay({
  bootstrap,
  onBootstrapUpdated,
}: SessionLockOverlayProps): ReactNode {
  const { vaultState, windowsHello, lockoutRemainingSeconds } =
    bootstrap.sessionStatus;

  const [setupPin, setSetupPin] = useState<string>("");
  const [confirmPin, setConfirmPin] = useState<string>("");
  const [timeoutMinutes, setTimeoutMinutes] = useState<number>(15);

  const [unlockPin, setUnlockPin] = useState<string>("");
  const [recoveryToken, setRecoveryToken] = useState<string>("");

  const [busy, setBusy] = useState<boolean>(false);
  const [helloBusy, setHelloBusy] = useState<boolean>(false);
  const [helloMarkedUnavailable, setHelloMarkedUnavailable] =
    useState<boolean>(false);
  const [localError, setLocalError] = useState<string | null>(null);
  const [countdown, setCountdown] = useState<number>(lockoutRemainingSeconds);

  useEffect(() => {
    setCountdown(lockoutRemainingSeconds);
  }, [lockoutRemainingSeconds]);

  useEffect(() => {
    if (countdown <= 0) {
      return;
    }
    const timer = window.setInterval(() => {
      setCountdown((prev) => (prev > 0 ? prev - 1 : 0));
    }, 1000);
    return () => {
      window.clearInterval(timer);
    };
  }, [countdown]);

  const applyIpcError = (err: SanitizedIpcError) => {
    if (err.retryAfterSeconds !== null && err.retryAfterSeconds > 0) {
      setCountdown(err.retryAfterSeconds);
    }
    if (err.code === "WINDOWS_HELLO_UNAVAILABLE") {
      setHelloMarkedUnavailable(true);
    }
    setLocalError(EN.ipc.errors[err.messageKey]);
  };

  const handleSetupSubmit = async (ev: FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    setLocalError(null);

    if (setupPin.length < 6 || setupPin.length > 12 || /\s/.test(setupPin)) {
      setLocalError(EN.lockScreen.pinLengthError);
      return;
    }
    if (setupPin !== confirmPin) {
      setLocalError(EN.lockScreen.pinMismatchError);
      return;
    }

    setBusy(true);
    const result = await initializeVault(setupPin, timeoutMinutes);
    setBusy(false);

    if (result.ok) {
      setSetupPin("");
      setConfirmPin("");
      onBootstrapUpdated(result.data, EN.bottomStrip.events.vaultInitialized);
      return;
    }

    applyIpcError(result.error);
  };

  const handlePinUnlock = async (ev: FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    if (countdown > 0) {
      return;
    }
    setLocalError(null);
    setBusy(true);
    const result = await unlockSessionWithPin(unlockPin);
    setBusy(false);

    if (result.ok) {
      setUnlockPin("");
      onBootstrapUpdated(result.data, EN.bottomStrip.events.sessionUnlocked);
      return;
    }

    setUnlockPin("");
    applyIpcError(result.error);
  };

  const handleWindowsHelloUnlock = async () => {
    if (helloBusy || busy) {
      return;
    }
    setLocalError(null);
    setHelloBusy(true);
    const result = await unlockSessionWithWindowsHello();
    setHelloBusy(false);

    if (result.ok) {
      onBootstrapUpdated(result.data, EN.bottomStrip.events.sessionUnlocked);
      return;
    }

    applyIpcError(result.error);
  };

  const handleCorruptedReset = async (ev: FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    setLocalError(null);
    setBusy(true);
    const result = await resetCorruptedVault(recoveryToken);
    setBusy(false);

    if (result.ok) {
      setRecoveryToken("");
      onBootstrapUpdated(result.data, EN.bottomStrip.events.consoleReady);
      return;
    }

    applyIpcError(result.error);
  };

  return (
    <div className="hud-canvas-grid fixed inset-0 z-50 flex items-center justify-center bg-[#06080A] p-4">
      <CornerFramePanel className="w-full max-w-[440px] p-6">
        <div className="flex items-center justify-between border-b border-[#1E2A35] pb-3.5">
          <div className="flex items-center gap-2">
            <span className="h-4 w-1 bg-[#00E5FF]" />
            <span className="font-hud text-[14px] font-bold tracking-[0.14em] text-[#E6EEF6]">
              {EN.brand.mark}
            </span>
          </div>
          {vaultState === "uninitialized" ? (
            <TacticalBadge label={EN.lockScreen.setupBadge} tone="cyan" />
          ) : vaultState === "corrupted" ? (
            <TacticalBadge label={EN.lockScreen.corruptedBadge} tone="crimson" />
          ) : (
            <TacticalBadge label={EN.lockScreen.lockedBadge} tone="amber" />
          )}
        </div>

        {vaultState === "uninitialized" ? (
          <form onSubmit={(ev) => void handleSetupSubmit(ev)} className="mt-4 space-y-4">
            <div>
              <h1 className="font-hud text-[17px] font-semibold text-[#E6EEF6]">
                {EN.lockScreen.setupTitle}
              </h1>
              <p className="mt-1.5 text-[12px] leading-relaxed text-[#9FB1C4]">
                {EN.lockScreen.setupDescription}
              </p>
            </div>

            {localError !== null ? (
              <div className="border border-[#FF2A4B]/50 bg-[#FF2A4B]/10 px-3 py-2 text-[12px] text-[#FF2A4B]">
                {localError}
              </div>
            ) : null}

            <div>
              <label className="block text-[12px] font-medium text-[#C8D6E5]">
                {EN.lockScreen.pinLabel}
              </label>
              <input
                type="password"
                value={setupPin}
                onChange={(e) => setSetupPin(e.target.value)}
                placeholder={EN.lockScreen.pinPlaceholder}
                autoComplete="new-password"
                maxLength={12}
                className="mt-1.5 w-full border border-[#1E2A35] bg-[#11171D] px-3 py-2 font-mono-tech text-[13px] text-[#E6EEF6] placeholder-[#526577] focus:border-[#00E5FF] focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-[12px] font-medium text-[#C8D6E5]">
                {EN.lockScreen.confirmPinLabel}
              </label>
              <input
                type="password"
                value={confirmPin}
                onChange={(e) => setConfirmPin(e.target.value)}
                placeholder={EN.lockScreen.confirmPinPlaceholder}
                autoComplete="new-password"
                maxLength={12}
                className="mt-1.5 w-full border border-[#1E2A35] bg-[#11171D] px-3 py-2 font-mono-tech text-[13px] text-[#E6EEF6] placeholder-[#526577] focus:border-[#00E5FF] focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-[12px] font-medium text-[#C8D6E5]">
                {EN.lockScreen.timeoutLabel}
              </label>
              <select
                value={timeoutMinutes}
                onChange={(e) => setTimeoutMinutes(Number(e.target.value))}
                className="mt-1.5 w-full border border-[#1E2A35] bg-[#11171D] px-3 py-2 text-[12px] text-[#E6EEF6] focus:border-[#00E5FF] focus:outline-none"
              >
                {EN.lockScreen.timeoutOptions.map((opt) => (
                  <option key={opt.minutes} value={opt.minutes}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            <button
              type="submit"
              disabled={busy}
              className="flex h-9 w-full items-center justify-center border border-[#00E5FF] bg-[#00E5FF]/15 font-hud text-[13px] font-semibold text-[#00E5FF] transition-colors hover:bg-[#00E5FF]/25 disabled:opacity-50"
            >
              {busy ? EN.lockScreen.setupSubmitting : EN.lockScreen.setupSubmit}
            </button>
          </form>
        ) : vaultState === "corrupted" ? (
          <form onSubmit={(ev) => void handleCorruptedReset(ev)} className="mt-4 space-y-4">
            <div>
              <h1 className="font-hud text-[17px] font-semibold text-[#E6EEF6]">
                {EN.lockScreen.corruptedTitle}
              </h1>
              <p className="mt-1.5 text-[12px] leading-relaxed text-[#9FB1C4]">
                {EN.lockScreen.corruptedDescription}
              </p>
            </div>

            {localError !== null ? (
              <div className="border border-[#FF2A4B]/50 bg-[#FF2A4B]/10 px-3 py-2 text-[12px] text-[#FF2A4B]">
                {localError}
              </div>
            ) : null}

            <div>
              <label className="block text-[12px] font-medium text-[#C8D6E5]">
                {EN.lockScreen.corruptedPromptLabel}
              </label>
              <input
                type="text"
                value={recoveryToken}
                onChange={(e) => setRecoveryToken(e.target.value)}
                placeholder={EN.lockScreen.corruptedTokenPlaceholder}
                className="mt-1.5 w-full border border-[#1E2A35] bg-[#11171D] px-3 py-2 font-mono-tech text-[12px] text-[#E6EEF6] placeholder-[#526577] focus:border-[#FF2A4B] focus:outline-none"
              />
            </div>

            <button
              type="submit"
              disabled={busy}
              className="flex h-9 w-full items-center justify-center border border-[#FF2A4B] bg-[#FF2A4B]/15 font-hud text-[13px] font-semibold text-[#FF2A4B] transition-colors hover:bg-[#FF2A4B]/25 disabled:opacity-50"
            >
              {EN.lockScreen.corruptedResetButton}
            </button>
          </form>
        ) : (
          <div className="mt-4 space-y-4">
            <div>
              <h1 className="font-hud text-[17px] font-semibold text-[#E6EEF6]">
                {EN.lockScreen.lockedTitle}
              </h1>
              <p className="mt-1.5 text-[12px] leading-relaxed text-[#9FB1C4]">
                {EN.lockScreen.lockedDescription}
              </p>
            </div>

            {countdown > 0 ? (
              <div className="border border-[#FFB000]/55 bg-[#FFB000]/10 px-3 py-2 font-mono-tech text-[11px] text-[#FFB000]">
                {EN.lockScreen.lockoutBannerPrefix}
                {countdown}
                {EN.lockScreen.lockoutBannerSuffix}
              </div>
            ) : null}

            {localError !== null ? (
              <div className="border border-[#FF2A4B]/50 bg-[#FF2A4B]/10 px-3 py-2 text-[12px] text-[#FF2A4B]">
                {localError}
              </div>
            ) : null}

            <button
              type="button"
              disabled={helloBusy || busy}
              onClick={() => void handleWindowsHelloUnlock()}
              className="flex h-9 w-full items-center justify-center gap-2 border border-[#00E5FF] bg-[#00E5FF]/15 font-hud text-[13px] font-semibold text-[#00E5FF] transition-colors hover:bg-[#00E5FF]/25 disabled:opacity-50"
            >
              <LockIcon />
              <span>
                {helloBusy
                  ? EN.lockScreen.windowsHelloVerifying
                  : EN.lockScreen.windowsHelloButton}
              </span>
            </button>

            {windowsHello !== "available" || helloMarkedUnavailable ? (
              <div className="border border-[#1E2A35] bg-[#11171D] px-3 py-2 text-[11px] text-[#8FA3B8]">
                {EN.lockScreen.windowsHelloUnavailableHint}
              </div>
            ) : null}

            <div className="flex items-center gap-3">
              <span className="h-px flex-1 bg-[#1E2A35]" />
              <span className="font-mono-tech text-[10px] tracking-[0.08em] text-[#5D7285]">
                {EN.lockScreen.dividerOrPin}
              </span>
              <span className="h-px flex-1 bg-[#1E2A35]" />
            </div>

            <form onSubmit={(ev) => void handlePinUnlock(ev)} className="space-y-3">
              <input
                type="password"
                value={unlockPin}
                onChange={(e) => setUnlockPin(e.target.value)}
                placeholder={EN.lockScreen.unlockPinPlaceholder}
                disabled={countdown > 0 || busy || helloBusy}
                maxLength={12}
                autoComplete="current-password"
                className="w-full border border-[#1E2A35] bg-[#11171D] px-3 py-2 font-mono-tech text-[13px] text-[#E6EEF6] placeholder-[#526577] focus:border-[#00E5FF] focus:outline-none disabled:opacity-50"
              />
              <button
                type="submit"
                disabled={countdown > 0 || busy || helloBusy || unlockPin.length === 0}
                className="flex h-9 w-full items-center justify-center border border-[#1E2A35] bg-[#11171D] font-hud text-[13px] font-semibold text-[#E6EEF6] transition-colors hover:border-[#00E5FF] hover:text-[#00E5FF] disabled:opacity-45"
              >
                {busy ? EN.lockScreen.unlockingButton : EN.lockScreen.unlockButton}
              </button>
            </form>
          </div>
        )}
      </CornerFramePanel>
    </div>
  );
}
