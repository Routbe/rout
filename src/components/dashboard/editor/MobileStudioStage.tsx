import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import { ChevronDown, ChevronUp, Maximize2 } from "lucide-react";
import { useI18n } from "@/shared/i18n";
import { cn } from "@/shared/lib/utils";
import { ProfileView } from "@/components/profile/ProfileView";
import { StudioSectionIcon, type StudioSymbol } from "@/components/studio/StudioSectionIcon";
import type { ProfileRecord } from "@/shared/lib/profile";
import { DynStyle } from "@/shared/components/DynStyle";

/** Virtual phone viewport the profile is laid out in before it is scaled to the stage. */
const PHONE_VIEWPORT = 390;
const STAGE_OPEN_KEY = "rout.studio.mobileStage.open";

interface MobileStudioStageProps<T extends string> {
  previewDraft: ProfileRecord;
  free: boolean;
  publicPath?: string;
  tabs: readonly { id: T; icon: StudioSymbol; label: string }[];
  tab: T;
  onTabChange: (tab: T) => void;
  /** Opens the full-size preview drawer. */
  onExpand: () => void;
}

/**
 * Phone-only Studio stage: the live draft stays in view while the member edits,
 * and the Studio sections are a compact icon rail beside it. Desktop keeps the
 * pinned preview aside and the horizontal tab row.
 */
export function MobileStudioStage<T extends string>({ previewDraft, free, publicPath, tabs, tab, onTabChange, onExpand }: MobileStudioStageProps<T>) {
  const { t } = useI18n();
  // Starts as the slim button row; the member's own choice is kept on this device.
  const [open, setOpenState] = useState(false);
  useEffect(() => {
    try { if (window.localStorage.getItem(STAGE_OPEN_KEY) === "1") setOpenState(true); } catch { /* storage unavailable */ }
  }, []);
  const setOpen = (next: boolean) => {
    setOpenState(next);
    try { window.localStorage.setItem(STAGE_OPEN_KEY, next ? "1" : "0"); } catch { /* storage unavailable */ }
  };
  const frameRef = useRef<HTMLDivElement>(null);
  const [scale, setScale] = useState(0.6);
  useEffect(() => {
    const el = frameRef.current;
    if (!open || !el) return;
    const update = () => { if (el.clientWidth > 0) setScale(el.clientWidth / PHONE_VIEWPORT); };
    update();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, [open]);

  const onKey = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    const back = open ? "ArrowUp" : "ArrowLeft";
    const forward = open ? "ArrowDown" : "ArrowRight";
    if (![back, forward, "Home", "End"].includes(event.key)) return;
    event.preventDefault();
    const next = event.key === "Home" ? 0 : event.key === "End" ? tabs.length - 1 : (index + (event.key === forward ? 1 : -1) + tabs.length) % tabs.length;
    const target = tabs[next];
    if (!target) return;
    event.currentTarget.parentElement?.querySelectorAll<HTMLButtonElement>('[role="tab"]')[next]?.focus();
    onTabChange(target.id);
  };

  const toggle = (
    <button type="button" onClick={() => setOpen(!open)} aria-expanded={open}
      aria-label={t(open ? "studio.stage.hide" : "studio.stage.show")} title={t(open ? "studio.stage.hide" : "studio.stage.show")}
      className="flex size-11 shrink-0 items-center justify-center rounded-xl text-muted-foreground transition-colors hover:bg-muted hover:text-foreground">
      {open ? <ChevronUp className="size-4" aria-hidden /> : <ChevronDown className="size-4" aria-hidden />}
    </button>
  );

  return (
    <div className={cn("sticky top-2 z-30 flex gap-1.5 rounded-2xl border border-border bg-background/90 p-1.5 shadow-sm backdrop-blur-lg lg:hidden", open ? "items-stretch" : "items-center")}>
      {open && (
        <div className="relative min-w-0 flex-1 overflow-hidden rounded-xl border border-border bg-background" data-interface-artwork>
          <div ref={frameRef} className="preview-noscroll absolute inset-0 overflow-y-auto overflow-x-hidden text-foreground">
            <DynStyle style={{ width: PHONE_VIEWPORT, zoom: scale }}><div >
              <ProfileView profile={previewDraft} free={free} publicPath={publicPath} preview />
            </div></DynStyle>
          </div>
          <button type="button" onClick={onExpand} aria-label={t("studio.stage.expand")} title={t("studio.stage.expand")}
            className="absolute bottom-1.5 right-1.5 flex size-11 items-center justify-center rounded-full border border-border bg-background/90 text-foreground shadow-sm backdrop-blur">
            <Maximize2 className="size-4" aria-hidden />
          </button>
        </div>
      )}
      <div role="tablist" aria-label="Studio" aria-orientation={open ? "vertical" : "horizontal"}
        className={cn("flex min-w-0 gap-1", open ? "shrink-0 flex-col justify-between" : "flex-1 overflow-x-auto [scrollbar-width:none] [&::-webkit-scrollbar]:hidden")}>
        {tabs.map(({ id, icon, label }, index) => (
          <button key={id} type="button" role="tab" aria-selected={tab === id} aria-label={label} title={label}
            tabIndex={tab === id ? 0 : -1} onClick={() => onTabChange(id)} onKeyDown={(event) => onKey(event, index)}
            className={cn("flex size-11 shrink-0 items-center justify-center rounded-xl transition-colors",
              tab === id ? "bg-foreground text-background" : "text-muted-foreground hover:bg-muted hover:text-foreground")}>
            <StudioSectionIcon kind={icon} className="size-5 text-current" />
          </button>
        ))}
        {open && toggle}
      </div>
      {!open && toggle}
    </div>
  );
}
