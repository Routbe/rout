import { useTranslation } from "react-i18next";
import { useState, type CSSProperties } from "react";
import { VerifiedAccountCheck } from "@/components/profile/VerifiedAccountCheck";
import { useQuery } from "@tanstack/react-query";
import { QrCode } from "lucide-react";
import { QRCodeSVG } from "qrcode.react";
import { BrandIcon } from "@/components/integrations/BrandIcon";
import { integrationById, shownLiveStats, type LiveStatKey } from "@/lib/integrations-catalog";
import { paymentUri } from "@/lib/integrations-rules";
import { proxied } from "@/lib/image-proxy-rules";
import { DynStyle } from "@/shared/components/DynStyle";

type Item = {
  provider: string;
  handle: string;
  verified: boolean;
  status: {
    title?: string;
    subtitle?: string;
    url?: string;
    image?: string | null;
    bio?: string;
    stats?: { label: string; value: number }[];
    videos?: { title: string; url: string; date: string | null; thumb: string }[];
    posts?: { title: string; url: string; date: string | null }[];
    chess?: { blitz?: number | null; rapid?: number | null; online?: boolean | null; challengeUrl?: string };
    duolingo?: { streak: number | null; languageName: string | null; totalXp: number | null };
  } | null;
};
type Theme = { card: string; border: string; text: string; muted: string };

/** Live connection cards on a public profile. External images go through the privacy proxy. */
export function ProfileIntegrations({ handle, theme, mode = null, provider, stats, exclude, buttonStyle }: {
  handle: string; theme: Theme;
  /** Same button shape as the profile's regular links. */
  buttonStyle?: CSSProperties; mode?: "pro" | "social" | null;
  /** Live component: render only this provider. */
  provider?: string;
  /** Live component: chosen stats (undefined = all). */
  stats?: string[];
  /** Providers placed as their own component elsewhere. */
  exclude?: string[];
}) {
  const q = useQuery({
    queryKey: ["profile-integrations", handle, mode],
    queryFn: async (): Promise<Item[]> => {
      const r = await fetch(`/api/public/integrations?handle=${encodeURIComponent(handle)}${mode ? `&mode=${mode}` : ""}`);
      return r.ok ? ((await r.json()) as { items: Item[] }).items : [];
    },
    staleTime: 60_000,
  });
  const items = (q.data ?? []).filter((it) => (provider ? it.provider === provider : !exclude?.includes(it.provider)));
  if (items.length === 0) return null;
  return (
    <div className={provider ? "grid w-full gap-2" : "mt-4 grid w-full max-w-sm gap-2"}>
      {items.map((it) => (
        <Card key={it.provider} item={filterItem(it, provider ? stats : undefined)} theme={theme} buttonStyle={buttonStyle} />
      ))}
    </div>
  );
}

const has = (set: Set<LiveStatKey>, k: LiveStatKey) => set.has(k);

/** Strips data the owner chose not to show on this component. */
export function filterItem(item: Item, selected: string[] | undefined): Item {
  if (!item.status || selected === undefined) return item;
  const show = shownLiveStats(item.provider, selected);
  const st = { ...item.status };
  if (!has(show, "bio")) delete st.bio;
  if (!has(show, "activity")) delete st.subtitle;
  if (st.stats) st.stats = st.stats.filter((x) => (/repo/i.test(x.label) ? has(show, "repos") : has(show, "followers")));
  if (st.chess) st.chess = { blitz: has(show, "blitz") ? st.chess.blitz : null, rapid: has(show, "rapid") ? st.chess.rapid : null, online: has(show, "online") ? st.chess.online : null, challengeUrl: has(show, "challenge") ? st.chess.challengeUrl : undefined };
  if (st.duolingo) st.duolingo = { streak: has(show, "streak") ? st.duolingo.streak : null, languageName: has(show, "language") ? st.duolingo.languageName : null, totalXp: has(show, "xp") ? st.duolingo.totalXp : null };
  if (!has(show, "videos")) delete st.videos;
  if (!has(show, "posts")) delete st.posts;
  return { ...item, status: st };
}

function DuolingoCard({ item, theme }: { item: Item; theme: Theme }) {
  const { t } = useTranslation();
  const meta = integrationById(item.provider);
  const d = item.status?.duolingo;
  if (!d) return null;
  return (
    <DynStyle style={{ background: theme.card, border: `1px solid ${theme.border}`, color: theme.text }}><a href={item.status?.url} target="_blank" rel="noopener noreferrer" className="flex items-center gap-3 rounded-2xl p-2.5" >
      <DynStyle style={{ border: `1px solid ${theme.border}` }}><span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-lg" >
        <BrandIcon icon={meta?.icon ?? null} className="h-5 w-5" />
      </span></DynStyle>
      <span className="min-w-0 flex-1 text-left">
        <DynStyle style={{ color: theme.muted }}><span className="block text-[10px] uppercase tracking-wider" >{meta?.label}</span></DynStyle>
        <span className="block truncate text-sm font-medium">
          {d.streak != null ? <>🔥 {d.streak} {d.streak === 1 ? t("profile.day") : t("profile.days")}  {t("profile.streak")} </> : item.status?.title ?? item.handle}
        </span>
        <DynStyle style={{ color: theme.muted }}><span className="mt-0.5 flex flex-wrap gap-1.5 text-[11px] tabular-nums" >
          {d.languageName ? <span> {t("profile.currentlyLearning")} {d.languageName}</span> : null}
          {d.totalXp != null ? <DynStyle style={{ border: `1px solid ${theme.border}` }}><span className="rounded px-1.5" >{d.totalXp.toLocaleString("nl-NL")} XP</span></DynStyle> : null}
        </span></DynStyle>
      </span>
    </a></DynStyle>
  );
}

function ChessCard({ item, theme }: { item: Item; theme: Theme }) {
  const { t } = useTranslation();
  const meta = integrationById(item.provider);
  const c = item.status?.chess ?? {};
  const img = proxied(item.status?.image);
  const online = c.online === true;
  return (
    <DynStyle style={{ background: theme.card, border: `1px solid ${theme.border}`, color: theme.text }}><div className="flex items-center gap-3 rounded-2xl p-2.5" >
      <a href={item.status?.url} target="_blank" rel="noopener noreferrer" className="relative shrink-0">
        {img ? (
          <img src={img} alt={t("image.profilePhotoOf", { name: item.handle })} loading="lazy" referrerPolicy="no-referrer" className="h-11 w-11 rounded-lg object-cover" />
        ) : (
          <DynStyle style={{ border: `1px solid ${theme.border}` }}><span className="flex h-11 w-11 items-center justify-center rounded-lg" >
            <BrandIcon icon={meta?.icon ?? null} className="h-5 w-5" />
          </span></DynStyle>
        )}
        {online && (
          <span className="absolute -right-0.5 -top-0.5 flex h-3 w-3" aria-label={t("profile.onlineNow")} title={t("profile.onlineNow")}>
            <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-500 opacity-75" />
            <DynStyle style={{ borderColor: theme.card }}><span className="relative inline-flex h-3 w-3 rounded-full border-2 bg-emerald-500"  /></DynStyle>
          </span>
        )}
      </a>
      <span className="min-w-0 flex-1 text-left">
        <DynStyle style={{ color: theme.muted }}><span className="flex items-center gap-1 text-[10px] uppercase tracking-wider" >
          {meta?.label}
          {online && <span className="normal-case tracking-normal text-emerald-500"> {t("profile.onlineSuffix")} </span>}
        </span></DynStyle>
        <span className="block truncate text-sm font-medium">{item.status?.title ?? item.handle}</span>
        <DynStyle style={{ color: theme.muted }}><span className="mt-0.5 flex gap-1.5 text-[11px] tabular-nums" >
          {c.blitz ? <DynStyle style={{ border: `1px solid ${theme.border}` }}><span className="rounded px-1.5" >⚡ {c.blitz}</span></DynStyle> : null}
          {c.rapid ? <DynStyle style={{ border: `1px solid ${theme.border}` }}><span className="rounded px-1.5" >⏱ {c.rapid}</span></DynStyle> : null}
        </span></DynStyle>
      </span>
      {c.challengeUrl && (
        <DynStyle style={{ background: theme.text, color: theme.card }}><a
          href={c.challengeUrl}
          target="_blank"
          rel="noopener noreferrer"
          className="shrink-0 rounded-full px-3 py-1.5 text-xs font-semibold transition-opacity hover:opacity-80"

        >
           {t("profile.challenge")} </a></DynStyle>
      )}
    </div></DynStyle>
  );
}

function FeedCard({ item, theme }: { item: Item; theme: Theme }) {
  const { t } = useTranslation();
  const posts = item.status?.posts ?? [];
  return (
    <DynStyle style={{ background: theme.card, border: `1px solid ${theme.border}`, color: theme.text }}><div className="rounded-2xl p-3 text-left" >
      <DynStyle style={{ color: theme.muted }}><span className="flex items-center gap-1.5 text-[10px] uppercase tracking-wider" >
        <BrandIcon icon="siRss" className="h-3 w-3" />  {t("profile.latestPosts")} {item.status?.title}
      </span></DynStyle>
      <ul className="mt-2 space-y-1.5">
        {posts.map((p) => (
          <li key={p.url}>
            <a href={p.url} target="_blank" rel="noopener noreferrer" className="block hover:opacity-80">
              <span className="block truncate text-sm font-medium">{p.title}</span>
              {p.date && <DynStyle style={{ color: theme.muted }}><span className="text-[11px]" >{new Date(p.date).toLocaleDateString("nl-BE", { day: "numeric", month: "short", year: "numeric" })}</span></DynStyle>}
            </a>
          </li>
        ))}
      </ul>
    </div></DynStyle>
  );
}

function VideoCard({ item, theme }: { item: Item; theme: Theme }) {
  const { t } = useTranslation();
  const videos = item.status?.videos ?? [];
  return (
    <DynStyle style={{ background: theme.card, border: `1px solid ${theme.border}`, color: theme.text }}><div className="rounded-2xl p-3 text-left" >
      <DynStyle style={{ color: theme.muted }}><a href={item.status?.url} target="_blank" rel="noopener noreferrer" className="flex items-center gap-1.5 text-[10px] uppercase tracking-wider hover:opacity-80" >
        <BrandIcon icon="siYoutube" className="h-3 w-3" />  {t("profile.latestVideos")} {item.status?.title}
      </a></DynStyle>
      <ul className="mt-2 space-y-2">
        {videos.map((v) => {
          const img = proxied(v.thumb);
          return (
            <li key={v.url}>
              <a href={v.url} target="_blank" rel="noopener noreferrer" className="flex items-center gap-2.5 hover:opacity-80">
                {img ? (
                  <img src={img} alt={v.title} loading="lazy" referrerPolicy="no-referrer" className="aspect-video w-24 shrink-0 rounded-lg object-cover" />
                ) : (
                  <DynStyle style={{ border: `1px solid ${theme.border}` }}><span className="aspect-video w-24 shrink-0 rounded-lg"  /></DynStyle>
                )}
                <span className="min-w-0">
                  <span className="line-clamp-2 text-sm font-medium">{v.title}</span>
                  {v.date && <DynStyle style={{ color: theme.muted }}><span className="text-[11px]" >{new Date(v.date).toLocaleDateString("nl-BE", { day: "numeric", month: "short", year: "numeric" })}</span></DynStyle>}
                </span>
              </a>
            </li>
          );
        })}
      </ul>
    </div></DynStyle>
  );
}

function Card({ item, theme, buttonStyle }: { item: Item; theme: Theme; buttonStyle?: CSSProperties }) {
  const { t } = useTranslation();
  const [showQr, setShowQr] = useState(false);
  if (item.status?.duolingo) return <DuolingoCard item={item} theme={theme} />;
  if (item.status?.chess) return <ChessCard item={item} theme={theme} />;
  if (item.status?.videos?.length) return <VideoCard item={item} theme={theme} />;
  if (item.status?.posts?.length) return <FeedCard item={item} theme={theme} />;
  const meta = integrationById(item.provider);
  const pay = paymentUri(item.provider, item.handle);
  const img = proxied(item.status?.image);
  const body = (
    <DynStyle style={{ background: theme.card, border: `1px solid ${theme.border}`, color: theme.text, borderRadius: "1rem", ...buttonStyle }}><div className="flex min-h-12 w-full items-center gap-3 p-2.5 pr-4 transition-opacity hover:opacity-80" >
      {img ? (
        <img src={img} alt={meta?.label ? `${meta.label} ${item.handle}` : item.handle} loading="lazy" referrerPolicy="no-referrer" className="h-11 w-11 shrink-0 rounded-lg object-cover" />
      ) : (
        <DynStyle style={{ border: `1px solid ${theme.border}` }}><span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-lg" >
          <BrandIcon icon={meta?.icon ?? null} className="h-5 w-5" />
        </span></DynStyle>
      )}
      <span className="min-w-0 flex-1 text-left">
        <DynStyle style={{ color: theme.muted }}><span className="flex items-center gap-1 text-[10px] uppercase tracking-wider" >
          {meta?.label ?? item.provider}
          {item.verified && <VerifiedAccountCheck name={item.status?.title} platform={meta?.label ?? item.provider} handle={item.handle} theme={theme} />}
        </span></DynStyle>
        <span className="block truncate text-sm font-medium">{pay ? t("profile.supportMe") : item.status?.title ?? item.handle}</span>
        <DynStyle style={{ color: theme.muted }}><span className="block truncate text-xs" >
          {pay ? item.handle : item.status?.subtitle ?? ""}
        </span></DynStyle>
        {!pay && item.status?.bio && <DynStyle style={{ color: theme.muted }}><span className="mt-0.5 line-clamp-2 text-xs" >{item.status.bio}</span></DynStyle>}
        {!pay && item.status?.stats?.length ? (
          <DynStyle style={{ color: theme.muted }}><span className="mt-1 flex gap-1.5 text-[11px] tabular-nums" >
            {item.status.stats.map((st) => (
              <DynStyle key={st.label} style={{ border: `1px solid ${theme.border}` }}><span  className="rounded px-1.5" >{st.value.toLocaleString("nl-BE")} {st.label}</span></DynStyle>
            ))}
          </span></DynStyle>
        ) : null}
      </span>
      {pay && <QrCode className="h-4 w-4 shrink-0" aria-hidden />}
    </div></DynStyle>
  );
  if (pay) {
    return (
      <div>
        <button type="button" className="w-full" onClick={() => setShowQr((v) => !v)} aria-expanded={showQr} aria-label={`${meta?.label} QR-code tonen`}>
          {body}
        </button>
        {showQr && (
          <DynStyle style={{ background: theme.card, border: `1px solid ${theme.border}` }}><div className="mt-2 flex flex-col items-center gap-2 rounded-2xl p-3" >
            <div className="rounded-lg bg-background p-2">
              <QRCodeSVG value={pay} size={160} />
            </div>
            <DynStyle style={{ color: theme.text }}><a href={pay} className="text-xs underline" >
               {t("profile.openWallet")} </a></DynStyle>
          </div></DynStyle>
        )}
      </div>
    );
  }
  return item.status?.url ? (
    <a href={item.status.url} target="_blank" rel="noopener noreferrer">
      {body}
    </a>
  ) : (
    body
  );
}
