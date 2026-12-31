import { BadgeCheck } from "lucide-react";
import { Popover, PopoverContent, PopoverTrigger } from "@/shared/ui/popover";
import { useI18n } from "@/shared/i18n";
import { DynStyle } from "@/shared/components/DynStyle";

/** Groen vinkje bij een gekoppeld account: opent dezelfde uitleg-popover als de identiteitsbadge. */
export function VerifiedAccountCheck({
  platform,
  handle,
  name,
  className = "h-3.5 w-3.5",
  theme,
  lastCheckedAt,
  followers,
  profileHandle,
}: {
  platform: string;
  handle?: string | null;
  /** Naam van het geverifieerde lid, zoals bij het blauwe vinkje. */
  name?: string | null;
  className?: string;
  theme?: { card: string; border: string; text: string; muted: string };
  /** Last automatic ownership check (ISO), when known. */
  lastCheckedAt?: string | null;
  /** Cached follower count text, when applicable. */
  followers?: string | null;
  /** ROUT handle that must appear in the platform bio. */
  profileHandle?: string | null;
}) {
  const { t } = useI18n();
  return (
    <Popover>
      <PopoverTrigger asChild>
        <button
          type="button"
          aria-label={t("profile.verifiedAccount")}
          onClick={(e) => { e.preventDefault(); e.stopPropagation(); }}
          className="inline-flex items-center text-emerald-500 transition-opacity hover:opacity-70 focus:outline-none focus-visible:ring-2 focus-visible:ring-current"
        >
          <BadgeCheck className={className} aria-hidden />
        </button>
      </PopoverTrigger>
      <DynStyle style={theme ? { background: theme.card, borderColor: theme.border, color: theme.text } : undefined}><PopoverContent
        align="center"
        className="w-72 rounded-xl border p-4 text-left"

      >
        <div className="flex items-start gap-2">
          <BadgeCheck className="mt-0.5 h-5 w-5 shrink-0 text-emerald-500" aria-hidden />
          <div className="space-y-1">
            <p className="text-sm font-semibold leading-tight">Geverifieerd Account-Eigendom</p>
            {name && <p className="text-sm font-medium">{name}</p>}
            <DynStyle style={theme ? { color: theme.muted } : undefined}><p className="text-xs font-medium" >
              {platform}{handle ? ` · @${handle.replace(/^@/, "")}` : ""}
            </p></DynStyle>
            <DynStyle style={theme ? { color: theme.muted } : undefined}><p className="text-xs leading-relaxed" >
              Eigendom geverifieerd via bio-link handshake ({profileHandle ? `rout.be/${profileHandle}` : "rout.be/handle"} in profiel-bio).
            </p></DynStyle>
            {lastCheckedAt && (
              <DynStyle style={theme ? { color: theme.muted } : undefined}><p className="text-xs" >
                Laatste check: {new Date(lastCheckedAt).toLocaleDateString("nl-BE", { day: "numeric", month: "long", year: "numeric" })}
              </p></DynStyle>
            )}
            {followers && (
              <DynStyle style={theme ? { color: theme.muted } : undefined}><p className="text-xs" >Volgers (gecachet): {followers}</p></DynStyle>
            )}
            <DynStyle style={theme ? { color: theme.muted } : undefined}><p className="text-xs font-medium" >
              Nul live tracking API-calls bij jouw bezoek.
            </p></DynStyle>
          </div>
        </div>
      </PopoverContent></DynStyle>
    </Popover>
  );
}
