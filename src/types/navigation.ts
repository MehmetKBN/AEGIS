export type ModuleId =
  | "topology"
  | "devices"
  | "traffic"
  | "radar"
  | "tools"
  | "rules"
  | "settings";

export type EventSeverity = "cyan" | "amber" | "green" | "crimson";

export interface RuntimeEventEntry {
  readonly id: string;
  readonly timestampUtc: string;
  readonly severity: EventSeverity;
  readonly message: string;
}

export type IpcSyncState = "querying" | "verified" | "fallback" | "fault";
