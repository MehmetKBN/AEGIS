import type { ReactNode } from "react";
import type { ModuleId } from "../types/navigation";

interface ModuleIconProps {
  readonly moduleId: ModuleId;
}

export function ModuleIcon({ moduleId }: ModuleIconProps): ReactNode {
  switch (moduleId) {
    case "topology":
      return (
        <svg viewBox="0 0 20 20" fill="none" className="h-4 w-4 stroke-current" strokeWidth="1.5">
          <circle cx="10" cy="10" r="2.25" />
          <circle cx="10" cy="10" r="6.75" strokeDasharray="2 2" />
          <path d="M10 1.5V4.5M10 15.5V18.5M1.5 10H4.5M15.5 10H18.5" />
        </svg>
      );
    case "devices":
      return (
        <svg viewBox="0 0 20 20" fill="none" className="h-4 w-4 stroke-current" strokeWidth="1.5">
          <rect x="2.5" y="3" width="15" height="5.5" />
          <rect x="2.5" y="11.5" width="15" height="5.5" />
          <path d="M5.5 5.75H6.5M5.5 14.25H6.5M9.5 5.75H14.5M9.5 14.25H14.5" />
        </svg>
      );
    case "traffic":
      return (
        <svg viewBox="0 0 20 20" fill="none" className="h-4 w-4 stroke-current" strokeWidth="1.5">
          <path d="M2 13.5H5.5L7.5 6.5L10.5 15L12.75 9.5H18" />
          <path d="M2 3.5H18M2 17.5H18" strokeOpacity="0.45" />
        </svg>
      );
    case "radar":
      return (
        <svg viewBox="0 0 20 20" fill="none" className="h-4 w-4 stroke-current" strokeWidth="1.5">
          <path d="M10 2.25L16.75 5.5V10.5C16.75 14.25 13.85 16.95 10 18C6.15 16.95 3.25 14.25 3.25 10.5V5.5L10 2.25Z" />
          <path d="M10 6.5V11M10 13.25V14" />
        </svg>
      );
    case "tools":
      return (
        <svg viewBox="0 0 20 20" fill="none" className="h-4 w-4 stroke-current" strokeWidth="1.5">
          <rect x="2.5" y="3" width="15" height="14" />
          <path d="M6 8L8.75 10.25L6 12.5M10.25 12.5H14" />
        </svg>
      );
    case "rules":
      return (
        <svg viewBox="0 0 20 20" fill="none" className="h-4 w-4 stroke-current" strokeWidth="1.5">
          <path d="M3 5.5H17M3 10H17M3 14.5H17" />
          <rect x="5.5" y="4" width="3" height="3" fill="#0C1014" />
          <rect x="11.5" y="8.5" width="3" height="3" fill="#0C1014" />
          <rect x="7.5" y="13" width="3" height="3" fill="#0C1014" />
        </svg>
      );
    case "settings":
      return (
        <svg viewBox="0 0 20 20" fill="none" className="h-4 w-4 stroke-current" strokeWidth="1.5">
          <rect x="3" y="3" width="14" height="14" />
          <rect x="7" y="7" width="6" height="6" />
          <path d="M10 1.5V3M10 17V18.5M1.5 10H3M17 10H18.5" />
        </svg>
      );
  }
}

export function LockIcon(): ReactNode {
  return (
    <svg viewBox="0 0 16 16" fill="none" className="h-3.5 w-3.5 stroke-current" strokeWidth="1.4">
      <rect x="3" y="7" width="10" height="7" />
      <path d="M5.25 7V4.75C5.25 3.23 6.48 2 8 2C9.52 2 10.75 3.23 10.75 4.75V7" />
    </svg>
  );
}
