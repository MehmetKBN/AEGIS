import { useMemo, useState, type ReactNode } from "react";
import {
  CornerFramePanel,
  TacticalBadge,
} from "../../components/TacticalPrimitives";
import type {
  DeviceCategory,
  DiscoveredDeviceRecord,
  TrustPosture,
} from "../../lib/ipc";
import { EN } from "../../locales/en";

interface DevicesViewProps {
  readonly trustPosture: TrustPosture;
  readonly devices: readonly DiscoveredDeviceRecord[];
  readonly isScanning: boolean;
  readonly selectedDeviceId: string | null;
  readonly onSelectDevice: (deviceId: string) => void;
  readonly onStartScan: () => void;
  readonly onCancelScan: () => void;
}

const ALL_CATEGORIES: readonly DeviceCategory[] = [
  "gateway",
  "thisHost",
  "workstation",
  "mobile",
  "ioT",
  "mediaConsole",
  "printer",
  "unknown",
];

export function DevicesView({
  trustPosture,
  devices,
  isScanning,
  selectedDeviceId,
  onSelectDevice,
  onStartScan,
  onCancelScan,
}: DevicesViewProps): ReactNode {
  const isTrusted = trustPosture === "trustedHome";
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [statusFilter, setStatusFilter] = useState<"all" | "online" | "offline">(
    "all",
  );
  const [categoryFilter, setCategoryFilter] = useState<DeviceCategory | "all">(
    "all",
  );
  const [roomFilter, setRoomFilter] = useState<string>("all");

  const filteredDevices = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    return devices.filter((dev) => {
      if (statusFilter === "online" && !dev.isOnline) {
        return false;
      }
      if (statusFilter === "offline" && dev.isOnline) {
        return false;
      }
      if (categoryFilter !== "all" && dev.effectiveCategory !== categoryFilter) {
        return false;
      }
      if (roomFilter !== "all" && (dev.roomGroup ?? "") !== roomFilter) {
        return false;
      }
      if (query.length === 0) {
        return true;
      }
      const haystack = `${dev.displayName} ${dev.hostname ?? ""} ${dev.ipv4Address} ${dev.macAddress} ${dev.vendorOui ?? ""} ${dev.roomGroup ?? ""} ${dev.notes ?? ""}`.toLowerCase();
      return haystack.includes(query);
    });
  }, [devices, searchQuery, statusFilter, categoryFilter, roomFilter]);

  return (
    <div className="p-4">
      <CornerFramePanel className="p-5">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1E2A35] pb-3.5">
          <div>
            <h1 className="font-hud text-[17px] font-semibold text-[#E6EEF6]">
              {EN.devicesView.title}
            </h1>
            <p className="text-[12px] text-[#8FA3B8]">
              {EN.devicesView.subtitle}
            </p>
          </div>

          <div className="flex items-center gap-2">
            <TacticalBadge
              label={`${devices.length}`}
              tone={isTrusted ? "cyan" : "neutral"}
            />
            {isTrusted ? (
              isScanning ? (
                <button
                  type="button"
                  onClick={onCancelScan}
                  className="border border-[#FFB000] bg-[#FFB000]/15 px-3 py-1.5 font-hud text-[12px] font-semibold text-[#FFB000] transition-colors hover:bg-[#FFB000]/25"
                >
                  {EN.devicesView.cancelScanButton}
                </button>
              ) : (
                <button
                  type="button"
                  onClick={onStartScan}
                  className="border border-[#00E5FF] bg-[#00E5FF]/15 px-3 py-1.5 font-hud text-[12px] font-semibold text-[#00E5FF] transition-colors hover:bg-[#00E5FF]/25"
                >
                  {EN.devicesView.scanButton}
                </button>
              )
            ) : null}
          </div>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-2.5 md:grid-cols-12">
          <div className="md:col-span-5">
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder={EN.devicesView.searchPlaceholder}
              className="w-full border border-[#1E2A35] bg-[#11171D] px-3 py-1.5 text-[12px] text-[#E6EEF6] placeholder-[#5D7285] focus:border-[#00E5FF] focus:outline-none"
            />
          </div>

          <div className="md:col-span-2">
            <select
              value={statusFilter}
              onChange={(e) =>
                setStatusFilter(
                  e.target.value as "all" | "online" | "offline",
                )
              }
              className="w-full border border-[#1E2A35] bg-[#11171D] px-2.5 py-1.5 text-[12px] text-[#E6EEF6] focus:border-[#00E5FF] focus:outline-none"
            >
              <option value="all">{EN.devicesView.filterStatusAll}</option>
              <option value="online">{EN.devicesView.filterStatusOnline}</option>
              <option value="offline">{EN.devicesView.filterStatusOffline}</option>
            </select>
          </div>

          <div className="md:col-span-3">
            <select
              value={categoryFilter}
              onChange={(e) =>
                setCategoryFilter(e.target.value as DeviceCategory | "all")
              }
              className="w-full border border-[#1E2A35] bg-[#11171D] px-2.5 py-1.5 text-[12px] text-[#E6EEF6] focus:border-[#00E5FF] focus:outline-none"
            >
              <option value="all">{EN.devicesView.filterCategoryAll}</option>
              {ALL_CATEGORIES.map((cat) => (
                <option key={cat} value={cat}>
                  {EN.deviceCategories[cat]}
                </option>
              ))}
            </select>
          </div>

          <div className="md:col-span-2">
            <select
              value={roomFilter}
              onChange={(e) => setRoomFilter(e.target.value)}
              className="w-full border border-[#1E2A35] bg-[#11171D] px-2.5 py-1.5 text-[12px] text-[#E6EEF6] focus:border-[#00E5FF] focus:outline-none"
            >
              <option value="all">{EN.devicesView.filterRoomAll}</option>
              {EN.roomPresets.map((room) => (
                <option key={room} value={room}>
                  {room}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="mt-4 overflow-x-auto border border-[#1E2A35] bg-[#11171D]">
          <div className="grid min-w-[780px] grid-cols-12 border-b border-[#1E2A35] bg-[#0C1014] px-3.5 py-2 text-[11px] font-medium text-[#7B90A4]">
            <span className="col-span-3">{EN.devicesView.columns.device}</span>
            <span className="col-span-2">{EN.devicesView.columns.ipv4}</span>
            <span className="col-span-2">{EN.devicesView.columns.mac}</span>
            <span className="col-span-2">{EN.devicesView.columns.vendor}</span>
            <span className="col-span-1">{EN.devicesView.columns.category}</span>
            <span className="col-span-1 text-right">
              {EN.devicesView.columns.latency}
            </span>
            <span className="col-span-1 text-right">
              {EN.devicesView.columns.status}
            </span>
          </div>

          {!isTrusted ? (
            <div className="px-4 py-10 text-center text-[12px] text-[#FFB000]">
              {EN.devicesView.sandboxNotice}
            </div>
          ) : filteredDevices.length === 0 ? (
            <div className="px-4 py-10 text-center text-[12px] text-[#8FA3B8]">
              {EN.devicesView.emptyInventoryNotice}
            </div>
          ) : (
            <div className="min-w-[780px] divide-y divide-[#1E2A35]">
              {filteredDevices.map((dev) => {
                const isSelected = selectedDeviceId === dev.id;
                return (
                  <button
                    key={dev.id}
                    type="button"
                    onClick={() => onSelectDevice(dev.id)}
                    className={`grid w-full grid-cols-12 items-center px-3.5 py-2.5 text-left transition-colors focus:outline-none ${
                      isSelected
                        ? "bg-[#00E5FF]/10"
                        : "hover:bg-[#0C1014]"
                    }`}
                  >
                    <div className="col-span-3 flex flex-col pr-2">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="truncate font-hud text-[13px] font-medium text-[#E6EEF6]">
                          {dev.displayName}
                        </span>
                        {dev.isThisHost ? (
                          <TacticalBadge
                            label={EN.devicesView.badgeThisPc}
                            tone="cyan"
                          />
                        ) : null}
                        {dev.isGateway ? (
                          <TacticalBadge
                            label={EN.devicesView.badgeGateway}
                            tone="green"
                          />
                        ) : null}
                        {dev.isNewlyDiscovered ? (
                          <TacticalBadge
                            label={EN.devicesView.badgeNew}
                            tone="amber"
                          />
                        ) : null}
                      </div>
                      {dev.roomGroup !== null ? (
                        <span className="mt-0.5 text-[11px] text-[#00E5FF]">
                          {dev.roomGroup}
                        </span>
                      ) : null}
                    </div>

                    <span className="col-span-2 font-mono-tech text-[12px] text-[#00E5FF]">
                      {dev.ipv4Address}
                    </span>

                    <span className="col-span-2 font-mono-tech text-[11px] text-[#9FB1C4]">
                      {dev.macAddress}
                    </span>

                    <span className="col-span-2 truncate pr-2 text-[12px] text-[#C8D6E5]">
                      {dev.vendorOui ?? EN.devicesView.unknownVendor}
                    </span>

                    <span className="col-span-1 text-[11px] text-[#9FB1C4]">
                      {EN.deviceCategories[dev.effectiveCategory]}
                    </span>

                    <span className="col-span-1 text-right font-mono-tech text-[11px] text-[#C8D6E5]">
                      {dev.latencyMs !== null
                        ? `${dev.latencyMs}${EN.devicesView.latencyUnit}`
                        : EN.devicesView.latencyUnavailable}
                    </span>

                    <div className="col-span-1 flex justify-end">
                      <TacticalBadge
                        label={
                          dev.isOnline
                            ? EN.devicesView.statusOnline
                            : EN.devicesView.statusOffline
                        }
                        tone={dev.isOnline ? "green" : "neutral"}
                      />
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>
      </CornerFramePanel>
    </div>
  );
}
