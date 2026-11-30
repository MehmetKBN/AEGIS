import type { MouseEvent, ReactNode } from "react";
import { EN } from "../locales/en";
import type { ModuleId } from "../types/navigation";
import { ModuleIcon } from "./HudIcons";

const PRIMARY_MODULES: readonly ModuleId[] = [
  "topology",
  "devices",
  "traffic",
  "radar",
  "tools",
  "rules",
];

interface LeftNavRailProps {
  readonly activeModule: ModuleId;
  readonly onSelectModule: (moduleId: ModuleId) => void;
}

export function LeftNavRail({
  activeModule,
  onSelectModule,
}: LeftNavRailProps): ReactNode {
  const handleSelect = (
    event: MouseEvent<HTMLButtonElement>,
    moduleId: ModuleId,
  ) => {
    event.currentTarget.blur();
    onSelectModule(moduleId);
  };

  const renderNavButton = (moduleId: ModuleId): ReactNode => {
    const meta = EN.nav.modules[moduleId];
    const isActive = activeModule === moduleId;

    return (
      <div
        key={moduleId}
        className="nav-rail-item relative flex justify-center px-1.5"
      >
        {isActive ? (
          <span className="absolute top-1 bottom-1 left-0 w-[2px] bg-[#00E5FF]" />
        ) : null}
        <button
          type="button"
          onClick={(ev) => handleSelect(ev, moduleId)}
          aria-label={meta.label}
          aria-current={isActive ? "page" : undefined}
          className={`nav-rail-button flex h-10 w-10 items-center justify-center border transition-colors focus:outline-none ${
            isActive
              ? "border-[#00E5FF]/50 bg-[#11171D] text-[#00E5FF]"
              : "border-transparent bg-transparent text-[#7B90A4] hover:border-[#1E2A35] hover:bg-[#11171D] hover:text-[#D8E2EC] focus-visible:border-[#00E5FF]/60"
          }`}
        >
          <ModuleIcon moduleId={moduleId} />
        </button>
        <div className="nav-rail-tooltip pointer-events-none absolute top-1/2 left-[62px] z-50 flex -translate-y-1/2 items-center border border-[#2A3B4C] bg-[#0C1014] px-3 py-1.5 whitespace-nowrap">
          <span className="mr-2 h-3 w-[2px] bg-[#00E5FF]" />
          <span className="font-hud text-[12px] font-medium text-[#E6EEF6]">
            {meta.label}
          </span>
        </div>
      </div>
    );
  };

  return (
    <nav
      aria-label={EN.nav.ariaLabel}
      className="relative z-40 flex w-[56px] shrink-0 flex-col justify-between border-r border-[#1E2A35] bg-[#0C1014] pt-9 pb-2.5"
    >
      <div className="flex flex-col gap-1.5">
        {PRIMARY_MODULES.map((moduleId) => renderNavButton(moduleId))}
      </div>

      <div className="flex flex-col gap-1 border-t border-[#1E2A35] pt-2.5">
        {renderNavButton("settings")}
      </div>
    </nav>
  );
}
