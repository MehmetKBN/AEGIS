import {
  useCallback,
  useEffect,
  useState,
  type FormEvent,
  type ReactNode,
} from "react";
import { StepUpModal } from "../../components/StepUpModal";
import {
  CornerFramePanel,
  TacticalBadge,
} from "../../components/TacticalPrimitives";
import {
  clearRuleSandboxLock,
  deleteAutomationRule,
  listAutomationRules,
  testAutomationRule,
  toggleAutomationRule,
  upsertAutomationRule,
  type AllowedRuleAction,
  type AutomationRuleRecord,
  type BootstrapStateResponse,
  type ReauthCredential,
  type RuleDryRunPreview,
  type RuleFiringRecord,
  type RuleTriggerKind,
  type SanitizedIpcError,
  type SecurityOverviewResponse,
} from "../../lib/ipc";
import { EN } from "../../locales/en";
import type { EventSeverity } from "../../types/navigation";

interface RulesViewProps {
  readonly bootstrap: BootstrapStateResponse;
  readonly onAppendEvent: (severity: EventSeverity, message: string) => void;
  readonly onOverviewUpdated: (
    next: SecurityOverviewResponse,
    eventMessage?: string,
  ) => void;
}

const TRIGGER_OPTIONS: readonly RuleTriggerKind[] = [
  "unknownMacJoined",
  "gatewayMacChanged",
  "upnpPortOpened",
  "ispPacketLossThreshold",
];

const ACTION_OPTIONS: readonly AllowedRuleAction[] = [
  "notify",
  "logSnapshot",
  "startIspIncident",
  "lockSensitiveActions",
];

export function RulesView({
  bootstrap,
  onAppendEvent,
  onOverviewUpdated,
}: RulesViewProps): ReactNode {
  const [rules, setRules] = useState<readonly AutomationRuleRecord[]>([]);
  const [recentFirings, setRecentFirings] = useState<
    readonly RuleFiringRecord[]
  >([]);
  const [sandboxLockedByRule, setSandboxLockedByRule] =
    useState<boolean>(false);
  const [unlockModalOpen, setUnlockModalOpen] = useState<boolean>(false);
  const [unlockBusy, setUnlockBusy] = useState<boolean>(false);
  const [unlockError, setUnlockError] = useState<SanitizedIpcError | null>(
    null,
  );

  const [editingRuleId, setEditingRuleId] = useState<string | null>(null);
  const [ruleName, setRuleName] = useState<string>("");
  const [triggerKind, setTriggerKind] =
    useState<RuleTriggerKind>("unknownMacJoined");
  const [thresholdPercent, setThresholdPercent] = useState<number>(15);
  const [allowedAction, setAllowedAction] =
    useState<AllowedRuleAction>("notify");
  const [cooldownSeconds, setCooldownSeconds] = useState<number>(300);
  const [enabled, setEnabled] = useState<boolean>(true);
  const [isSaving, setIsSaving] = useState<boolean>(false);

  const [testingRuleId, setTestingRuleId] = useState<string | null>(null);
  const [dryRunPreview, setDryRunPreview] =
    useState<RuleDryRunPreview | null>(null);
  const [inlineError, setInlineError] = useState<string | null>(null);

  const loadRulesOverview = useCallback(async () => {
    const res = await listAutomationRules();
    if (res.ok) {
      setRules(res.data.rules);
      setRecentFirings(res.data.recentFirings);
      setSandboxLockedByRule(res.data.sandboxLockedByRule);
    }
  }, []);

  useEffect(() => {
    void loadRulesOverview();
  }, [loadRulesOverview]);

  const resetForm = () => {
    setEditingRuleId(null);
    setRuleName("");
    setTriggerKind("unknownMacJoined");
    setThresholdPercent(15);
    setAllowedAction("notify");
    setCooldownSeconds(300);
    setEnabled(true);
  };

  const handleEditRule = (rule: AutomationRuleRecord) => {
    setEditingRuleId(rule.id);
    setRuleName(rule.name);
    setTriggerKind(rule.triggerKind);
    setThresholdPercent(rule.thresholdPercent ?? 15);
    setAllowedAction(rule.allowedAction);
    setCooldownSeconds(rule.cooldownSeconds);
    setEnabled(rule.enabled);
  };

  const handleSaveRule = async (e: FormEvent) => {
    e.preventDefault();
    setInlineError(null);
    setIsSaving(true);
    const res = await upsertAutomationRule({
      id: editingRuleId,
      name: ruleName,
      triggerKind,
      thresholdPercent:
        triggerKind === "ispPacketLossThreshold" ? thresholdPercent : null,
      allowedAction,
      cooldownSeconds,
      enabled,
    });
    setIsSaving(false);
    if (res.ok) {
      setRules(res.data.rules);
      setRecentFirings(res.data.recentFirings);
      setSandboxLockedByRule(res.data.sandboxLockedByRule);
      resetForm();
      onAppendEvent("green", EN.bottomStrip.events.ruleSaved);
    } else {
      setInlineError(EN.ipc.errors[res.error.messageKey]);
    }
  };

  const handleToggleRule = async (rule: AutomationRuleRecord) => {
    setInlineError(null);
    const res = await toggleAutomationRule(rule.id, !rule.enabled);
    if (res.ok) {
      setRules(res.data.rules);
      setRecentFirings(res.data.recentFirings);
    } else {
      setInlineError(EN.ipc.errors[res.error.messageKey]);
    }
  };

  const handleDeleteRule = async (ruleId: string) => {
    setInlineError(null);
    const res = await deleteAutomationRule(ruleId);
    if (res.ok) {
      setRules(res.data.rules);
      setRecentFirings(res.data.recentFirings);
      if (editingRuleId === ruleId) {
        resetForm();
      }
      onAppendEvent("amber", EN.bottomStrip.events.ruleDeleted);
    } else {
      setInlineError(EN.ipc.errors[res.error.messageKey]);
    }
  };

  const handleTestRule = async (ruleId: string) => {
    setInlineError(null);
    setTestingRuleId(ruleId);
    const res = await testAutomationRule(ruleId);
    setTestingRuleId(null);
    if (res.ok) {
      setDryRunPreview(res.data);
    } else {
      setInlineError(EN.ipc.errors[res.error.messageKey]);
    }
  };

  const handleConfirmUnlockSandbox = async (credential: ReauthCredential) => {
    setUnlockError(null);
    setUnlockBusy(true);
    const res = await clearRuleSandboxLock(credential);
    setUnlockBusy(false);
    if (res.ok) {
      setUnlockModalOpen(false);
      setSandboxLockedByRule(res.data.sandboxLockedByRule);
      onOverviewUpdated(res.data, EN.bottomStrip.events.ruleSandboxUnlocked);
      return;
    }
    setUnlockError(res.error);
  };

  const effectiveRuleLock =
    sandboxLockedByRule || bootstrap.sandboxLockedByRule;

  return (
    <div className="flex flex-col gap-4 p-4">
      <CornerFramePanel className="bg-[#0C1014] p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="font-hud text-[17px] font-semibold text-[#E6EEF6]">
              {EN.rulesView.title}
            </h1>
            <p className="text-[12px] text-[#8FA3B8]">
              {EN.rulesView.subtitle}
            </p>
          </div>
          <TacticalBadge label={EN.readiness.ready} tone="cyan" />
        </div>

        {effectiveRuleLock ? (
          <div className="mt-3 flex flex-wrap items-center justify-between gap-3 border border-[#FFB000] bg-[#1F1605] p-3">
            <div>
              <div className="font-hud text-[13px] font-semibold text-[#FFB000]">
                {EN.rulesView.sandboxLockBannerTitle}
              </div>
              <div className="text-[12px] text-[#D8B467]">
                {EN.rulesView.sandboxLockBannerBody}
              </div>
            </div>
            <button
              type="button"
              onClick={() => {
                setUnlockError(null);
                setUnlockModalOpen(true);
              }}
              className="border border-[#FFB000] bg-[#0C1014] px-3 py-1 font-hud text-[11px] font-semibold text-[#FFB000] hover:bg-[#2E2108]"
            >
              {EN.rulesView.unlockRuleSandboxButton}
            </button>
          </div>
        ) : null}

        {inlineError !== null ? (
          <div className="mt-3 border border-[#FF2A4B]/60 bg-[#FF2A4B]/10 px-3 py-2 text-[12px] text-[#FF8A9B]">
            {inlineError}
          </div>
        ) : null}
      </CornerFramePanel>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <CornerFramePanel className="bg-[#0C1014] p-4 xl:col-span-5">
          <h2 className="border-b border-[#1E2A35] pb-2.5 font-hud text-[14px] font-semibold text-[#E6EEF6]">
            {EN.rulesView.createCardTitle}
          </h2>

          <form onSubmit={handleSaveRule} className="mt-3 flex flex-col gap-3">
            <div>
              <label className="block text-[11px] text-[#8FA3B8]">
                {EN.rulesView.nameLabel}
              </label>
              <input
                type="text"
                required
                minLength={3}
                maxLength={72}
                value={ruleName}
                onChange={(e) => setRuleName(e.target.value)}
                placeholder={EN.rulesView.namePlaceholder}
                className="mt-1 w-full border border-[#1E2A35] bg-[#06080A] px-3 py-1.5 text-[12px] text-[#E6EEF6] focus:border-[#00E5FF] focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-[11px] text-[#8FA3B8]">
                {EN.rulesView.triggerLabel}
              </label>
              <select
                value={triggerKind}
                onChange={(e) =>
                  setTriggerKind(e.target.value as RuleTriggerKind)
                }
                className="mt-1 w-full border border-[#1E2A35] bg-[#06080A] px-3 py-1.5 text-[12px] text-[#E6EEF6] focus:border-[#00E5FF] focus:outline-none"
              >
                {TRIGGER_OPTIONS.map((trig) => (
                  <option key={trig} value={trig}>
                    {EN.rulesView.triggers[trig]}
                  </option>
                ))}
              </select>
            </div>

            {triggerKind === "ispPacketLossThreshold" ? (
              <div>
                <label className="block text-[11px] text-[#8FA3B8]">
                  {EN.rulesView.thresholdLabel}
                </label>
                <input
                  type="number"
                  min={1}
                  max={100}
                  value={thresholdPercent}
                  onChange={(e) =>
                    setThresholdPercent(
                      Number.parseInt(e.target.value, 10) || 10,
                    )
                  }
                  className="mt-1 w-full border border-[#1E2A35] bg-[#06080A] px-3 py-1.5 font-mono-tech text-[12px] text-[#E6EEF6] focus:border-[#00E5FF] focus:outline-none"
                />
              </div>
            ) : null}

            <div>
              <label className="block text-[11px] text-[#8FA3B8]">
                {EN.rulesView.actionLabel}
              </label>
              <select
                value={allowedAction}
                onChange={(e) =>
                  setAllowedAction(e.target.value as AllowedRuleAction)
                }
                className="mt-1 w-full border border-[#1E2A35] bg-[#06080A] px-3 py-1.5 text-[12px] text-[#E6EEF6] focus:border-[#00E5FF] focus:outline-none"
              >
                {ACTION_OPTIONS.map((act) => (
                  <option key={act} value={act}>
                    {EN.rulesView.actions[act]}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="block text-[11px] text-[#8FA3B8]">
                {EN.rulesView.cooldownLabel}
              </label>
              <input
                type="number"
                min={30}
                max={86400}
                value={cooldownSeconds}
                onChange={(e) =>
                  setCooldownSeconds(
                    Number.parseInt(e.target.value, 10) || 300,
                  )
                }
                className="mt-1 w-full border border-[#1E2A35] bg-[#06080A] px-3 py-1.5 font-mono-tech text-[12px] text-[#E6EEF6] focus:border-[#00E5FF] focus:outline-none"
              />
            </div>

            <div className="flex items-center gap-2 pt-1">
              <button
                type="submit"
                disabled={isSaving || ruleName.trim().length < 3}
                className="border border-[#00E5FF] bg-[#00E5FF]/15 px-3.5 py-1.5 font-hud text-[12px] font-semibold text-[#00E5FF] hover:bg-[#00E5FF]/25 disabled:opacity-50"
              >
                {isSaving
                  ? EN.rulesView.savingRuleButton
                  : EN.rulesView.saveRuleButton}
              </button>
              {editingRuleId !== null ? (
                <button
                  type="button"
                  onClick={resetForm}
                  className="border border-[#1E2A35] bg-[#11171D] px-3 py-1.5 font-hud text-[12px] text-[#8FA3B8] hover:text-[#E6EEF6]"
                >
                  {EN.rulesView.cancelEditButton}
                </button>
              ) : null}
            </div>
          </form>
        </CornerFramePanel>

        <CornerFramePanel className="bg-[#0C1014] p-4 xl:col-span-7">
          <h2 className="border-b border-[#1E2A35] pb-2.5 font-hud text-[14px] font-semibold text-[#E6EEF6]">
            {EN.rulesView.rulesListTitle}
          </h2>

          {rules.length === 0 ? (
            <div className="mt-3 border border-[#1E2A35] bg-[#06080A] p-4 text-[12px] text-[#7B90A4]">
              {EN.rulesView.rulesEmpty}
            </div>
          ) : (
            <div className="mt-3 flex flex-col gap-2.5">
              {rules.map((rule) => (
                <div
                  key={rule.id}
                  className="flex flex-wrap items-center justify-between gap-3 border border-[#1E2A35] bg-[#06080A] p-3"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-hud text-[13px] font-semibold text-[#E6EEF6]">
                        {rule.name}
                      </span>
                      <TacticalBadge
                        label={
                          rule.enabled
                            ? EN.rulesView.enabledBadge
                            : EN.rulesView.disabledBadge
                        }
                        tone={rule.enabled ? "green" : "neutral"}
                      />
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px] text-[#8FA3B8]">
                      <span className="text-[#00E5FF]">
                        {EN.rulesView.triggers[rule.triggerKind]}
                        {rule.thresholdPercent !== null
                          ? ` (>= ${rule.thresholdPercent}%)`
                          : ""}
                      </span>
                      <span>→</span>
                      <span className="font-semibold text-[#D8E2EC]">
                        {EN.rulesView.actions[rule.allowedAction]}
                      </span>
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-3 font-mono-tech text-[10px] text-[#6E8296]">
                      <span>
                        {EN.rulesView.cooldownPrefix} {rule.cooldownSeconds}s
                      </span>
                      <span>
                        {EN.rulesView.firedCountPrefix} {rule.fireCount}
                        {EN.rulesView.timesSuffix}
                      </span>
                      <span>
                        {EN.rulesView.lastFiredPrefix}{" "}
                        {rule.lastFiredAtUtc !== null
                          ? rule.lastFiredAtUtc.replace("T", " ").slice(0, 19)
                          : EN.rulesView.neverFired}
                      </span>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => {
                        void handleToggleRule(rule);
                      }}
                      className={`border px-2.5 py-1 font-hud text-[11px] font-semibold ${
                        rule.enabled
                          ? "border-[#10B981]/60 bg-[#10B981]/15 text-[#10B981]"
                          : "border-[#1E2A35] bg-[#11171D] text-[#8FA3B8]"
                      }`}
                    >
                      {rule.enabled
                        ? EN.rulesView.enabledBadge
                        : EN.rulesView.disabledBadge}
                    </button>
                    <button
                      type="button"
                      disabled={testingRuleId === rule.id}
                      onClick={() => {
                        void handleTestRule(rule.id);
                      }}
                      className="border border-[#00E5FF]/50 bg-[#00E5FF]/10 px-2.5 py-1 font-hud text-[11px] text-[#00E5FF] hover:bg-[#00E5FF]/20"
                    >
                      {testingRuleId === rule.id
                        ? EN.rulesView.testingButton
                        : EN.rulesView.testButton}
                    </button>
                    <button
                      type="button"
                      onClick={() => handleEditRule(rule)}
                      className="border border-[#1E2A35] bg-[#11171D] px-2.5 py-1 font-hud text-[11px] text-[#D8E2EC] hover:border-[#00E5FF]"
                    >
                      {EN.rulesView.editButton}
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        void handleDeleteRule(rule.id);
                      }}
                      className="border border-[#FF2A4B]/50 bg-[#FF2A4B]/10 px-2.5 py-1 font-hud text-[11px] text-[#FF8A9B] hover:bg-[#FF2A4B]/20"
                    >
                      {EN.rulesView.deleteButton}
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}

          {dryRunPreview !== null ? (
            <div className="mt-3 border border-[#00E5FF]/60 bg-[#06080A] p-3">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <span className="font-hud text-[12px] font-semibold text-[#00E5FF]">
                    {EN.rulesView.dryRunCardTitle}: {dryRunPreview.ruleName}
                  </span>
                  <TacticalBadge
                    label={
                      dryRunPreview.wouldFireOnSample
                        ? EN.rulesView.dryRunWouldFireBadge
                        : !dryRunPreview.cooldownReady
                          ? `${EN.rulesView.dryRunCooldownBadge} (${dryRunPreview.cooldownRemainingSeconds}s)`
                          : EN.rulesView.dryRunDisabledBadge
                    }
                    tone={dryRunPreview.wouldFireOnSample ? "green" : "amber"}
                  />
                </div>
                <button
                  type="button"
                  onClick={() => setDryRunPreview(null)}
                  className="text-[11px] text-[#8FA3B8] hover:text-[#E6EEF6]"
                >
                  {EN.rulesView.dryRunDismissButton}
                </button>
              </div>
              <div className="mt-2 text-[12px] text-[#D8E2EC]">
                {dryRunPreview.simulatedEventSummary}
              </div>
              <div className="mt-1 text-[11px] text-[#8FA3B8]">
                {dryRunPreview.simulatedActionDescription}
              </div>
            </div>
          ) : null}
        </CornerFramePanel>
      </div>

      <CornerFramePanel className="bg-[#0C1014] p-4">
        <h2 className="border-b border-[#1E2A35] pb-2.5 font-hud text-[14px] font-semibold text-[#E6EEF6]">
          {EN.rulesView.historyCardTitle}
        </h2>
        {recentFirings.length === 0 ? (
          <div className="mt-3 border border-[#1E2A35] bg-[#06080A] p-3 text-[12px] text-[#7B90A4]">
            {EN.rulesView.historyEmpty}
          </div>
        ) : (
          <div className="hud-scrollbar mt-3 max-h-[200px] overflow-y-auto border border-[#1E2A35] bg-[#06080A]">
            <table className="w-full border-collapse text-left text-[11px]">
              <thead>
                <tr className="border-b border-[#1E2A35] bg-[#11171D] font-hud text-[#8FA3B8]">
                  <th className="px-2.5 py-1.5">
                    {EN.rulesView.historyColumns.time}
                  </th>
                  <th className="px-2.5 py-1.5">
                    {EN.rulesView.historyColumns.rule}
                  </th>
                  <th className="px-2.5 py-1.5">
                    {EN.rulesView.historyColumns.trigger}
                  </th>
                  <th className="px-2.5 py-1.5">
                    {EN.rulesView.historyColumns.action}
                  </th>
                  <th className="px-2.5 py-1.5">
                    {EN.rulesView.historyColumns.summary}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E2A35]">
                {recentFirings.map((firing) => (
                  <tr key={firing.id} className="hover:bg-[#11171D]/60">
                    <td className="px-2.5 py-1.5 font-mono-tech text-[#8FA3B8]">
                      {firing.firedAtUtc.replace("T", " ").slice(0, 19)}
                    </td>
                    <td className="px-2.5 py-1.5 font-semibold text-[#E6EEF6]">
                      {firing.ruleName}
                    </td>
                    <td className="px-2.5 py-1.5 text-[#00E5FF]">
                      {EN.rulesView.triggers[firing.triggerKind]}
                    </td>
                    <td className="px-2.5 py-1.5 text-[#10B981]">
                      {EN.rulesView.actions[firing.actionTaken]}
                    </td>
                    <td className="px-2.5 py-1.5 text-[#C8D6E5]">
                      {firing.summary}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </CornerFramePanel>

      <StepUpModal
        isOpen={unlockModalOpen}
        title={EN.stepUpModal.unlockRuleSandboxTitle}
        description={EN.stepUpModal.unlockRuleSandboxDescription}
        confirmLabel={EN.rulesView.unlockRuleSandboxButton}
        tone="amber"
        windowsHelloAvailable={
          bootstrap.sessionStatus.windowsHello === "available"
        }
        isSubmitting={unlockBusy}
        error={unlockError}
        onConfirm={(cred) => {
          void handleConfirmUnlockSandbox(cred);
        }}
        onCancel={() => {
          setUnlockModalOpen(false);
          setUnlockError(null);
        }}
      />
    </div>
  );
}
