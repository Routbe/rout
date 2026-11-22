import { Check } from "lucide-react";
import { ROUT_PRESETS, GRADIENT_PRESETS } from "@/lib/profile-design";
import { themeOf } from "@/lib/profile";
import { useI18n } from "@/lib/i18n";
import { cn } from "@/lib/utils";

const RADIUS: Record<string, string> = { sharp: "rounded-none", rounded: "rounded-md", pill: "rounded-full" };

/** Canvas of a preset id, or undefined when none is chosen. */
export function presetCanvas(id: string): string | undefined {
  const p = ROUT_PRESETS.find((x) => x.id === id);
  return p ? canvasOf(p) : undefined;
}

/** Canvas colour of a preset, as the profile will show it. Design artwork, not interface colour. */
function canvasOf(p: (typeof ROUT_PRESETS)[number]): string {
  const d = p.design;
  if (d.wallpaperType === "gradient") {
    const g = GRADIENT_PRESETS.find((x) => x.id === d.wallpaperGradient);
    if (g) return g.css;
  }
  return d.wallpaperColor ?? themeOf(p.themeId)?.bg ?? "";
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
            <button
              key={p.id}
              type="button"
              role="radio"
              aria-checked={active}
              onClick={() => onChange(p.id)}
              style={{ animationDelay: `${i * 40}ms` }}
              className={cn(
                "group relative flex flex-col gap-2 rounded-2xl border bg-card p-2 text-left transition-all duration-200 animate-in fade-in zoom-in-95 fill-mode-both motion-reduce:animate-none",
                "hover:-translate-y-0.5 hover:shadow-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                active ? "border-foreground shadow-md" : "border-border",
              )}
            >
              <span
                aria-hidden
                className="flex h-24 flex-col items-center justify-center gap-1.5 overflow-hidden rounded-xl px-4"
                style={{ background: canvasOf(p) }}
              >
                <span className="h-3 w-3 rounded-full" style={{ background: theme?.accent }} />
                <span
                  className={cn("h-3.5 w-full border", radius)}
                  style={{ borderColor: theme?.border, background: p.design.buttonVariant === "outline" ? "transparent" : theme?.card }}
                />
                <span
                  className={cn("h-3.5 w-full border", radius)}
                  style={{ borderColor: theme?.border, background: p.design.buttonVariant === "outline" ? "transparent" : theme?.card }}
                />
              </span>
              <span className="flex items-center justify-between gap-1 px-1 pb-0.5 text-sm font-medium">
                {p.label}
                {active ? <Check className="h-4 w-4 shrink-0 animate-in zoom-in-50" aria-hidden /> : null}
              </span>
            </button>
          );
        })}
      </div>
      <p className="text-xs text-muted-foreground">{t("tour.style.later")}</p>
    </div>
  );
}
