import { listen } from "@tauri-apps/api/event";
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { BottomEventStrip } from "./components/BottomEventStrip";
import { LeftNavRail } from "./components/LeftNavRail";
import { RightInspectorDrawer } from "./components/RightInspectorDrawer";
import { SessionLockOverlay } from "./components/SessionLockOverlay";
import { TacticalBadge } from "./components/TacticalPrimitives";
import { TopStatusBar } from "./components/TopStatusBar";
import { DevicesView } from "./features/devices/DevicesView";
import { RadarView } from "./features/radar/RadarView";
import { RulesView } from "./features/rules/RulesView";
import { SettingsView } from "./features/settings/SettingsView";
import { ToolsView } from "./features/tools/ToolsView";
import { TopologyView } from "./features/topology/TopologyView";
import { TrafficView } from "./features/traffic/TrafficView";
import {
  cancelLanScan,
  captureTimeMachineSnapshot,
  FAIL_CLOSED_BOOTSTRAP_FALLBACK,
  getBootstrapState,
  getRadarSnapshot,
  getSecurityOverview,
  getTimeMachineSnapshot,
  getTrafficSnapshot,
  hasTauriInternals,
  listDevices,
  listTimeMachineSnapshots,
  lockSession,
  recordUserActivity,
  startLanScan,
  type BootstrapStateResponse,
  type DeviceInventoryResponse,
  type DiscoveredDeviceRecord,
  type RuleAlertNotification,
  type ScanProgressPayload,
  type SecurityOverviewResponse,
  type TimeMachineSnapshotDetail,
  type TimeMachineSnapshotSummary,
} from "./lib/ipc";
import { EN } from "./locales/en";
import type {
  EventSeverity,
  ModuleId,
  RuntimeEventEntry,
} from "./types/navigation";

function currentUtcTimestamp(): string {
  const iso = new Date().toISOString();
  return iso.slice(11, 19);
}

export function App(): ReactNode {
  const [activeModule, setActiveModule] = useState<ModuleId>("topology");
  const [isInspectorOpen, setIsInspectorOpen] = useState<boolean>(true);
  const [isStreamExpanded, setIsStreamExpanded] = useState<boolean>(true);
  const [bootstrap, setBootstrap] = useState<BootstrapStateResponse>(
    FAIL_CLOSED_BOOTSTRAP_FALLBACK,
  );
  const [overview, setOverview] = useState<SecurityOverviewResponse | null>(
    null,
  );
  const [devices, setDevices] = useState<readonly DiscoveredDeviceRecord[]>([]);
  const [selectedDeviceId, setSelectedDeviceId] = useState<string | null>(null);
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [scanProgress, setScanProgress] = useState<ScanProgressPayload | null>(
    null,
  );
  const [snapshots, setSnapshots] = useState<
    readonly TimeMachineSnapshotSummary[]
  >([]);
  const [activePlaybackSnapshot, setActivePlaybackSnapshot] =
    useState<TimeMachineSnapshotDetail | null>(null);
  const [isCapturingSnapshot, setIsCapturingSnapshot] =
    useState<boolean>(false);
  const [activeRuleAlert, setActiveRuleAlert] =
    useState<RuleAlertNotification | null>(null);
  const [events, setEvents] = useState<readonly RuntimeEventEntry[]>(() => [
    {
      id: "evt_0",
      timestampUtc: currentUtcTimestamp(),
      severity: "cyan",
      message: EN.bottomStrip.events.consoleReady,
    },
  ]);

  const sequenceCounter = useRef<number>(1);
  const lastActivityPingMs = useRef<number>(0);
  const seenRuleAlertKeysRef = useRef<Set<string>>(new Set());

  const appendEvent = useCallback(
    (severity: EventSeverity, message: string) => {
      const nextId = sequenceCounter.current;
      sequenceCounter.current += 1;
      setEvents((previous) => [
        ...previous.slice(-49),
        {
          id: `evt_${nextId}`,
          timestampUtc: currentUtcTimestamp(),
          severity,
          message,
        },
      ]);
    },
    [],
  );

  const resetEventLogOnLock = useCallback(() => {
    const nextId = sequenceCounter.current;
    sequenceCounter.current += 1;
    seenRuleAlertKeysRef.current.clear();
    setEvents([
      {
        id: `evt_${nextId}`,
        timestampUtc: currentUtcTimestamp(),
        severity: "amber",
        message: EN.bottomStrip.events.sessionLocked,
      },
    ]);
  }, []);

  const syncTimeMachineSnapshots = useCallback(async () => {
    const res = await listTimeMachineSnapshots();
    if (res.ok) {
      setSnapshots(res.data);
    }
  }, []);

  const syncDeviceInventory = useCallback(async () => {
    const inv = await listDevices();
    if (inv.ok) {
      setDevices(inv.data.devices);
      setIsScanning(inv.data.isScanning);
    }
    void syncTimeMachineSnapshots();
  }, [syncTimeMachineSnapshots]);

  const primeUnlockedTelemetryCounters = useCallback(async () => {
    void getTrafficSnapshot();
    void getRadarSnapshot();
  }, []);

  const refreshOverviewAndBootstrap = useCallback(async () => {
    const seq = sequenceCounter.current;
    sequenceCounter.current += 1;
    const bootOutcome = await getBootstrapState(`sync_${seq}`);
    if (!bootOutcome.ok) {
      setBootstrap(FAIL_CLOSED_BOOTSTRAP_FALLBACK);
      setOverview(null);
      setDevices([]);
      setSnapshots([]);
      setActivePlaybackSnapshot(null);
      return;
    }

    setBootstrap(bootOutcome.data);
    if (bootOutcome.data.sessionLockState === "unlockedStandard") {
      const ov = await getSecurityOverview();
      if (ov.ok) {
        setOverview(ov.data);
      }
      await syncDeviceInventory();
      void primeUnlockedTelemetryCounters();
    } else {
      setOverview(null);
      setDevices([]);
      setSnapshots([]);
      setActivePlaybackSnapshot(null);
      setActiveRuleAlert(null);
      setSelectedDeviceId(null);
      setIsScanning(false);
      setScanProgress(null);
      resetEventLogOnLock();
    }
  }, [
    primeUnlockedTelemetryCounters,
    resetEventLogOnLock,
    syncDeviceInventory,
  ]);

  useEffect(() => {
    void refreshOverviewAndBootstrap();
  }, [refreshOverviewAndBootstrap]);

  useEffect(() => {
    if (!hasTauriInternals()) {
      return;
    }

    let disposed = false;
    let unlistenBootstrap: (() => void) | null = null;
    let unlistenProgress: (() => void) | null = null;
    let unlistenDiscovery: (() => void) | null = null;
    let unlistenRuleAlert: (() => void) | null = null;

    void listen<BootstrapStateResponse>(
      "aegis://bootstrap-updated",
      (event) => {
        if (disposed) {
          return;
        }
        setBootstrap((prev) => {
          const lockChanged =
            prev.sessionLockState !== event.payload.sessionLockState;
          const postureChanged =
            prev.trustPosture !== event.payload.trustPosture;

          if (event.payload.sessionLockState === "locked") {
            if (lockChanged) {
              setOverview(null);
              setDevices([]);
              setSnapshots([]);
              setActivePlaybackSnapshot(null);
              setActiveRuleAlert(null);
              setSelectedDeviceId(null);
              setIsScanning(false);
              setScanProgress(null);
              resetEventLogOnLock();
            }
          } else if (lockChanged || postureChanged) {
            void getSecurityOverview().then((ov) => {
              if (ov.ok && !disposed) {
                setOverview(ov.data);
              }
            });
            void syncDeviceInventory();
            appendEvent(
              event.payload.trustPosture === "trustedHome" ? "green" : "amber",
              event.payload.trustPosture === "trustedHome"
                ? EN.bottomStrip.events.postureTrusted
                : EN.bottomStrip.events.postureSandbox,
            );
          }

          return event.payload;
        });
      },
    ).then((dispose) => {
      if (disposed) {
        dispose();
      } else {
        unlistenBootstrap = dispose;
      }
    });

    void listen<ScanProgressPayload>("aegis://scan-progress", (event) => {
      if (disposed) {
        return;
      }
      const payload = event.payload;
      setScanProgress(payload);
      if (
        payload.phase === "completed" ||
        payload.phase === "cancelled" ||
        payload.phase === "idle"
      ) {
        setIsScanning(false);
      } else {
        setIsScanning(true);
      }
    }).then((dispose) => {
      if (disposed) {
        dispose();
      } else {
        unlistenProgress = dispose;
      }
    });

    void listen<DeviceInventoryResponse>(
      "aegis://discovery-updated",
      (event) => {
        if (disposed) {
          return;
        }
        setDevices(event.payload.devices);
        setIsScanning(event.payload.isScanning);
        setScanProgress(null);
        void syncTimeMachineSnapshots();
        appendEvent("green", EN.bottomStrip.events.scanCompleted);
      },
    ).then((dispose) => {
      if (disposed) {
        dispose();
      } else {
        unlistenDiscovery = dispose;
      }
    });

    void listen<RuleAlertNotification>("aegis://rule-alert", (event) => {
      if (disposed) {
        return;
      }
      const alertKey = `${event.payload.ruleId}::${event.payload.firedAtUtc}`;
      if (seenRuleAlertKeysRef.current.has(alertKey)) {
        return;
      }
      seenRuleAlertKeysRef.current.add(alertKey);
      if (seenRuleAlertKeysRef.current.size > 128) {
        const oldest = seenRuleAlertKeysRef.current.values().next().value;
        if (oldest !== undefined) {
          seenRuleAlertKeysRef.current.delete(oldest);
        }
      }
      setActiveRuleAlert(event.payload);
      appendEvent("amber", event.payload.summary);
      void syncTimeMachineSnapshots();
    }).then((dispose) => {
      if (disposed) {
        dispose();
      } else {
        unlistenRuleAlert = dispose;
      }
    });

    return () => {
      disposed = true;
      if (unlistenBootstrap !== null) {
        unlistenBootstrap();
      }
      if (unlistenProgress !== null) {
        unlistenProgress();
      }
      if (unlistenDiscovery !== null) {
        unlistenDiscovery();
      }
      if (unlistenRuleAlert !== null) {
        unlistenRuleAlert();
      }
    };
  }, [
    appendEvent,
    resetEventLogOnLock,
    syncDeviceInventory,
    syncTimeMachineSnapshots,
  ]);

  useEffect(() => {
    if (bootstrap.sessionLockState !== "unlockedStandard") {
      return;
    }

    const notifyActivity = () => {
      const now = Date.now();
      if (now - lastActivityPingMs.current < 20_000) {
        return;
      }
      lastActivityPingMs.current = now;
      void recordUserActivity().then((res) => {
        if (!res.ok && res.error.code === "SESSION_LOCKED") {
          void refreshOverviewAndBootstrap();
        }
      });
    };

    window.addEventListener("pointerdown", notifyActivity, { passive: true });
    window.addEventListener("keydown", notifyActivity, { passive: true });
    return () => {
      window.removeEventListener("pointerdown", notifyActivity);
      window.removeEventListener("keydown", notifyActivity);
    };
  }, [bootstrap.sessionLockState, refreshOverviewAndBootstrap]);

  const handleBootstrapUpdatedFromLockScreen = useCallback(
    (next: BootstrapStateResponse, eventMessage: string) => {
      setBootstrap(next);
      appendEvent("green", eventMessage);
      if (next.sessionLockState === "unlockedStandard") {
        void getSecurityOverview().then((ov) => {
          if (ov.ok) {
            setOverview(ov.data);
          }
        });
        void syncDeviceInventory();
        void primeUnlockedTelemetryCounters();
      }
    },
    [appendEvent, primeUnlockedTelemetryCounters, syncDeviceInventory],
  );

  const handleOverviewUpdated = useCallback(
    (next: SecurityOverviewResponse, eventMessage?: string) => {
      setOverview(next);
      setBootstrap((prev) => ({
        ...prev,
        trustPosture: next.trustPosture,
        sandboxLockedByRule: next.sandboxLockedByRule,
        liveNetwork: next.liveNetwork,
        sessionStatus: {
          ...prev.sessionStatus,
          idleTimeoutMinutes: next.settings.idleTimeoutMinutes,
        },
        workspaceReadiness: {
          ...prev.workspaceReadiness,
          discoveryEngine:
            next.trustPosture === "trustedHome"
              ? "ready"
              : "sandboxRestricted",
          defenseRadar:
            next.trustPosture === "trustedHome"
              ? "ready"
              : "sandboxRestricted",
          rulesEngine: "ready",
        },
      }));
      void syncDeviceInventory();
      void primeUnlockedTelemetryCounters();
      if (eventMessage !== undefined) {
        appendEvent(
          next.trustPosture === "trustedHome" ? "green" : "cyan",
          eventMessage,
        );
      }
    },
    [appendEvent, primeUnlockedTelemetryCounters, syncDeviceInventory],
  );

  const handleStartScan = useCallback(async () => {
    setActivePlaybackSnapshot(null);
    setIsScanning(true);
    appendEvent("cyan", EN.bottomStrip.events.scanStarted);
    const res = await startLanScan();
    if (res.ok) {
      setDevices(res.data.devices);
    } else {
      setIsScanning(false);
      appendEvent("amber", EN.ipc.errors[res.error.messageKey]);
    }
  }, [appendEvent]);

  const handleCancelScan = useCallback(async () => {
    const res = await cancelLanScan();
    setIsScanning(false);
    setScanProgress(null);
    if (res.ok) {
      setDevices(res.data.devices);
    }
    appendEvent("amber", EN.bottomStrip.events.scanCancelled);
  }, [appendEvent]);

  const handleSelectDevice = useCallback((deviceId: string) => {
    setSelectedDeviceId(deviceId);
    setIsInspectorOpen(true);
  }, []);

  const handleDeviceUpdated = useCallback(
    (updated: DiscoveredDeviceRecord, eventMessage: string) => {
      setDevices((prev) =>
        prev.map((item) => (item.id === updated.id ? updated : item)),
      );
      setActivePlaybackSnapshot((prevSnap) => {
        if (prevSnap === null) {
          return null;
        }
        return {
          ...prevSnap,
          devices: prevSnap.devices.map((item) =>
            item.id === updated.id
              ? {
                  ...item,
                  nickname: updated.nickname,
                  displayName: updated.displayName,
                  roomGroup: updated.roomGroup,
                  customCategory: updated.customCategory,
                  effectiveCategory: updated.effectiveCategory,
                  notes: updated.notes,
                }
              : item,
          ),
        };
      });
      appendEvent("cyan", eventMessage);
    },
    [appendEvent],
  );

  const handleSelectSnapshotId = useCallback(
    async (snapshotId: number) => {
      const res = await getTimeMachineSnapshot(snapshotId);
      if (res.ok) {
        setActivePlaybackSnapshot(res.data);
        setActiveModule("topology");
        appendEvent("amber", EN.bottomStrip.events.playbackActivated);
      }
    },
    [appendEvent],
  );

  const handleReturnToLive = useCallback(() => {
    setActivePlaybackSnapshot(null);
    appendEvent("cyan", EN.bottomStrip.events.playbackReturnedLive);
  }, [appendEvent]);

  const handleCaptureSnapshot = useCallback(async () => {
    setIsCapturingSnapshot(true);
    const res = await captureTimeMachineSnapshot("MANUAL_CAPTURE");
    setIsCapturingSnapshot(false);
    if (res.ok) {
      await syncTimeMachineSnapshots();
      appendEvent("green", EN.bottomStrip.events.snapshotCaptured);
    } else {
      appendEvent("amber", EN.ipc.errors[res.error.messageKey]);
    }
  }, [appendEvent, syncTimeMachineSnapshots]);

  const handleLockRequest = useCallback(async () => {
    const res = await lockSession();
    if (res.ok) {
      setBootstrap(res.data);
      setOverview(null);
      setDevices([]);
      setSnapshots([]);
      setActivePlaybackSnapshot(null);
      setActiveRuleAlert(null);
      setSelectedDeviceId(null);
      setIsScanning(false);
      setScanProgress(null);
      resetEventLogOnLock();
    }
  }, [resetEventLogOnLock]);

  const activeDeviceList =
    activePlaybackSnapshot !== null
      ? activePlaybackSnapshot.devices
      : devices;

  const selectedDevice = useMemo(
    () => activeDeviceList.find((d) => d.id === selectedDeviceId) ?? null,
    [activeDeviceList, selectedDeviceId],
  );

  const activeModuleMeta = EN.nav.modules[activeModule];
  const isLocked = bootstrap.sessionLockState === "locked";

  const renderModuleViewport = (): ReactNode => {
    switch (activeModule) {
      case "topology":
        return (
          <TopologyView
            bootstrap={bootstrap}
            liveNetwork={overview?.liveNetwork ?? bootstrap.liveNetwork}
            devices={devices}
            playbackSnapshot={activePlaybackSnapshot}
            isScanning={isScanning}
            scanProgress={scanProgress}
            selectedDeviceId={selectedDeviceId}
            onSelectDevice={handleSelectDevice}
            onStartScan={() => {
              void handleStartScan();
            }}
            onCancelScan={() => {
              void handleCancelScan();
            }}
            onOpenSettings={() => setActiveModule("settings")}
            onRefresh={() => {
              void refreshOverviewAndBootstrap();
            }}
            onReturnToLive={handleReturnToLive}
          />
        );
      case "devices":
        return (
          <DevicesView
            trustPosture={bootstrap.trustPosture}
            devices={devices}
            isScanning={isScanning}
            selectedDeviceId={selectedDeviceId}
            onSelectDevice={handleSelectDevice}
            onStartScan={() => {
              void handleStartScan();
            }}
            onCancelScan={() => {
              void handleCancelScan();
            }}
          />
        );
      case "traffic":
        return (
          <TrafficView bootstrap={bootstrap} onAppendEvent={appendEvent} />
        );
      case "radar":
        return (
          <RadarView
            bootstrap={bootstrap}
            onAppendEvent={appendEvent}
            onOpenSettings={() => setActiveModule("settings")}
          />
        );
      case "tools":
        return (
          <ToolsView
            bootstrap={bootstrap}
            devices={devices}
            onAppendEvent={appendEvent}
          />
        );
      case "rules":
        return (
          <RulesView
            bootstrap={bootstrap}
            onAppendEvent={appendEvent}
            onOverviewUpdated={handleOverviewUpdated}
          />
        );
      case "settings":
        return (
          <SettingsView
            bootstrap={bootstrap}
            overview={overview}
            onOverviewUpdated={handleOverviewUpdated}
          />
        );
    }
  };

  return (
    <div className="relative flex h-screen w-screen flex-col overflow-hidden bg-[#06080A] text-[#D8E2EC]">
      <TopStatusBar
        bootstrap={bootstrap}
        onLockRequest={() => {
          void handleLockRequest();
        }}
      />

      <div className="flex min-h-0 flex-1">
        <LeftNavRail
          activeModule={activeModule}
          onSelectModule={setActiveModule}
        />

        <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
          <div className="flex h-[32px] shrink-0 items-center justify-between border-b border-[#1E2A35] bg-[#0C1014] px-4">
            <div className="flex items-center gap-2.5 text-[12px]">
              <span className="font-hud font-semibold text-[#E6EEF6]">
                {activeModuleMeta.label}
              </span>
              <span className="text-[#3C5064]">
                {EN.shellControls.dotSeparator}
              </span>
              <span className="hidden text-[#8FA3B8] sm:inline">
                {activeModuleMeta.summary}
              </span>
            </div>
          </div>

          {activeRuleAlert !== null ? (
            <div className="flex shrink-0 items-center justify-between gap-3 border-b border-[#FFB000] bg-[#1F1605] px-4 py-2">
              <div className="flex flex-wrap items-center gap-2.5 text-[12px]">
                <TacticalBadge
                  label={EN.ruleAlertBanner.badge}
                  tone="amber"
                />
                <span className="font-semibold text-[#FFD166]">
                  {activeRuleAlert.ruleName}:
                </span>
                <span className="text-[#E6EEF6]">
                  {activeRuleAlert.summary}
                </span>
              </div>
              <button
                type="button"
                onClick={() => setActiveRuleAlert(null)}
                className="border border-[#FFB000]/60 bg-[#0C1014] px-2.5 py-0.5 font-hud text-[11px] text-[#FFB000] hover:bg-[#2E2108]"
              >
                {EN.ruleAlertBanner.dismissButton}
              </button>
            </div>
          ) : null}

          <main className="hud-canvas-grid hud-scrollbar relative min-h-0 flex-1 overflow-y-auto">
            {renderModuleViewport()}
          </main>

          <BottomEventStrip
            isExpanded={isStreamExpanded}
            onToggle={() => setIsStreamExpanded((current) => !current)}
            events={events}
            trustPosture={bootstrap.trustPosture}
            snapshots={snapshots}
            activePlaybackSnapshot={activePlaybackSnapshot}
            isCapturingSnapshot={isCapturingSnapshot}
            onSelectSnapshotId={(id) => {
              void handleSelectSnapshotId(id);
            }}
            onReturnToLive={handleReturnToLive}
            onCaptureSnapshot={() => {
              void handleCaptureSnapshot();
            }}
          />
        </div>

        <RightInspectorDrawer
          isOpen={isInspectorOpen}
          onToggle={() => setIsInspectorOpen((current) => !current)}
          selectedDevice={selectedDevice}
          onDeviceUpdated={handleDeviceUpdated}
        />
      </div>

      {isLocked && hasTauriInternals() ? (
        <SessionLockOverlay
          bootstrap={bootstrap}
          onBootstrapUpdated={handleBootstrapUpdatedFromLockScreen}
        />
      ) : null}
    </div>
  );
}
