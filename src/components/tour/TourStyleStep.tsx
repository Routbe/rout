import { Check } from "lucide-react";
import { ROUT_PRESETS } from "@/lib/profile-design";
import { themeOf } from "@/shared/lib/profile";
import { useI18n } from "@/shared/i18n";
import { cn } from "@/shared/lib/utils";
import { DynStyle } from "@/shared/components/DynStyle";

const RADIUS: Record<string, string> = { sharp: "rounded-none", rounded: "rounded-md", pill: "rounded-full" };

/**
 * Canvas a preset really gives the public profile: presets switch the custom
 * background off, so the profile shows the theme's own colour (see wallpaperStyle).
 */
function canvasOf(p: (typeof ROUT_PRESETS)[number]): string {
  return themeOf(p.themeId)?.bg ?? "";
}

/**
 * Stap 3: één ROUT-stijl kiezen. Dezelfde presets als de Studio, zodat de
 * rondleiding nooit een kleur of knop belooft die de Studio niet kent.
 */
export function TourStyleStep({ value, onChange }: { value: string; onChange: (id: string) => void }) {
  const { t } = useI18n();
  return (
    <div className="space-y-5">
      <div className="space-y-2">
        <h2 className="text-xl font-semibold tracking-tight sm:text-2xl">{t("tour.style.title")}</h2>
        <p className="text-sm text-muted-foreground">{t("tour.style.body")}</p>
      </div>
      <div role="radiogroup" aria-label={t("tour.style.title")} className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {ROUT_PRESETS.map((p, i) => {
          const theme = themeOf(p.themeId);
          const active = value === p.id;
          const radius = RADIUS[p.design.buttonRadius ?? "rounded"] ?? "rounded-md";
          return (
            <DynStyle key={p.id} style={{ animationDelay: `${i * 40}ms` }}><button

              type="button"
              role="radio"
              aria-checked={active}
              onClick={() => onChange(p.id)}

              className={cn(
                "group relative flex flex-col gap-2 rounded-2xl border bg-card p-2 text-left transition-all duration-200 animate-in fade-in zoom-in-95 fill-mode-both motion-reduce:animate-none",
                "hover:-translate-y-0.5 hover:shadow-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                active ? "border-foreground shadow-md" : "border-border",
              )}
            >
              <DynStyle style={{ background: canvasOf(p) }}><span
                aria-hidden
                className="flex h-24 flex-col items-center justify-center gap-1.5 overflow-hidden rounded-xl px-4"

              >
                <DynStyle style={{ background: theme?.accent }}><span className="h-3 w-3 rounded-full"  /></DynStyle>
                <DynStyle style={{ borderColor: theme?.border, background: p.design.buttonVariant === "outline" ? "transparent" : theme?.card }}><span
                  className={cn("h-3.5 w-full border", radius)}

                /></DynStyle>
                <DynStyle style={{ borderColor: theme?.border, background: p.design.buttonVariant === "outline" ? "transparent" : theme?.card }}><span
                  className={cn("h-3.5 w-full border", radius)}

                /></DynStyle>
              </span></DynStyle>
              <span className="flex items-center justify-between gap-1 px-1 pb-0.5 text-sm font-medium">
                {p.label}
                {active ? <Check className="h-4 w-4 shrink-0 animate-in zoom-in-50" aria-hidden /> : null}
              </span>
            </button></DynStyle>
          );
        })}
      </div>
      <p className="text-xs text-muted-foreground">{t("tour.style.later")}</p>
    </div>
  );
}
