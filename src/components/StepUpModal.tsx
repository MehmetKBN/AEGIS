import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import type { ReauthCredential, SanitizedIpcError } from "../lib/ipc";
import { EN } from "../locales/en";
import { CornerFramePanel, TacticalBadge } from "./TacticalPrimitives";

export interface StepUpModalProps {
  readonly isOpen: boolean;
  readonly title: string;
  readonly description: string;
  readonly confirmLabel?: string;
  readonly tone?: "cyan" | "crimson" | "amber";
  readonly windowsHelloAvailable: boolean;
  readonly isSubmitting: boolean;
  readonly error: SanitizedIpcError | null;
  readonly onConfirm: (credential: ReauthCredential) => void;
  readonly onCancel: () => void;
}

export function StepUpModal({
  isOpen,
  title,
  description,
  confirmLabel,
  tone = "cyan",
  windowsHelloAvailable,
  isSubmitting,
  error,
  onConfirm,
  onCancel,
}: StepUpModalProps): ReactNode {
  const [authMethod, setAuthMethod] = useState<"windowsHello" | "pin">(
    windowsHelloAvailable ? "windowsHello" : "pin",
  );
  const [pin, setPin] = useState<string>("");

  useEffect(() => {
    if (isOpen) {
      setAuthMethod(windowsHelloAvailable ? "windowsHello" : "pin");
      setPin("");
    } else {
      setPin("");
    }
  }, [isOpen, windowsHelloAvailable]);

  if (!isOpen) {
    return null;
  }

  const handleSubmit = (ev: FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    if (isSubmitting) {
      return;
    }
    if (authMethod === "windowsHello") {
      onConfirm({ method: "windowsHello" });
      return;
    }
    const candidatePin = pin;
    setPin("");
    onConfirm({ method: "pin", pin: candidatePin });
  };

  const handleCancelClick = () => {
    setPin("");
    onCancel();
  };

  const confirmButtonStyles =
    tone === "crimson"
      ? "border-[#FF2A4B] bg-[#FF2A4B]/15 text-[#FF2A4B] hover:bg-[#FF2A4B]/25"
      : tone === "amber"
        ? "border-[#FFB000] bg-[#FFB000]/15 text-[#FFB000] hover:bg-[#FFB000]/25"
        : "border-[#00E5FF] bg-[#00E5FF]/15 text-[#00E5FF] hover:bg-[#00E5FF]/25";

  const lockoutSeconds =
    error?.code === "AUTH_LOCKED_OUT" ? error.retryAfterSeconds : null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={title}
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#06080A]/85 p-4 backdrop-blur-xs"
    >
      <CornerFramePanel className="w-full max-w-[440px] bg-[#0C1014] p-5 shadow-2xl">
        <div className="flex items-center justify-between gap-2 border-b border-[#1E2A35] pb-3">
          <span className="font-hud text-[15px] font-semibold text-[#E6EEF6]">
            {title}
          </span>
          <TacticalBadge label={EN.stepUpModal.badge} tone={tone} />
        </div>

        <p className="mt-3 text-[12px] leading-relaxed text-[#9FB1C4]">
          {description}
        </p>

        {error !== null ? (
          <div className="mt-3 border border-[#FF2A4B]/55 bg-[#FF2A4B]/10 px-3 py-2 text-[12px] text-[#FF8A9B]">
            <div>{EN.ipc.errors[error.messageKey]}</div>
            {lockoutSeconds !== null && lockoutSeconds > 0 ? (
              <div className="mt-0.5 font-mono-tech text-[11px] text-[#FFB000]">
                {EN.stepUpModal.lockoutPrefix}
                {lockoutSeconds}
                {EN.stepUpModal.lockoutSuffix}
              </div>
            ) : null}
          </div>
        ) : null}

        <form onSubmit={handleSubmit} className="mt-4 space-y-3">
          <div>
            <label className="block text-[11px] font-medium text-[#C8D6E5]">
              {EN.stepUpModal.methodLabel}
            </label>
            <select
              value={authMethod}
              disabled={isSubmitting}
              onChange={(e) => {
                setAuthMethod(
                  e.target.value === "windowsHello" ? "windowsHello" : "pin",
                );
                setPin("");
              }}
              className="mt-1 w-full border border-[#1E2A35] bg-[#11171D] px-3 py-1.5 text-[12px] text-[#E6EEF6] focus:border-[#00E5FF] focus:outline-none"
            >
              {windowsHelloAvailable ? (
                <option value="windowsHello">
                  {EN.stepUpModal.useWindowsHello}
                </option>
              ) : null}
              <option value="pin">{EN.stepUpModal.useSecurityPin}</option>
            </select>
          </div>

          {authMethod === "pin" ? (
            <div>
              <label className="block text-[11px] font-medium text-[#C8D6E5]">
                {EN.stepUpModal.pinLabel}
              </label>
              <input
                type="password"
                autoFocus
                disabled={isSubmitting}
                value={pin}
                onChange={(e) => setPin(e.target.value)}
                placeholder={EN.stepUpModal.pinPlaceholder}
                maxLength={12}
                className="mt-1 w-full border border-[#1E2A35] bg-[#11171D] px-3 py-1.5 font-mono-tech text-[12px] text-[#E6EEF6] placeholder-[#526577] focus:border-[#00E5FF] focus:outline-none"
              />
            </div>
          ) : null}

          <div className="flex items-center justify-end gap-2 pt-2">
            <button
              type="button"
              disabled={isSubmitting}
              onClick={handleCancelClick}
              className="border border-[#1E2A35] bg-[#11171D] px-3.5 py-1.5 font-hud text-[12px] text-[#9FB1C4] transition-colors hover:text-[#E6EEF6] disabled:opacity-50"
            >
              {EN.stepUpModal.cancelButton}
            </button>
            <button
              type="submit"
              disabled={
                isSubmitting || (authMethod === "pin" && pin.length < 6)
              }
              className={`border px-3.5 py-1.5 font-hud text-[12px] font-semibold transition-colors disabled:opacity-45 ${confirmButtonStyles}`}
            >
              {isSubmitting
                ? EN.stepUpModal.verifyingButton
                : (confirmLabel ?? EN.stepUpModal.confirmButton)}
            </button>
          </div>
        </form>
      </CornerFramePanel>
    </div>
  );
}
