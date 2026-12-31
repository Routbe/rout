import { useTranslation } from "react-i18next";
import { BrandLoader } from "@/shared/components/BrandLoader";
import { Button } from "@/shared/ui/button";
import { useCallback, useEffect, useRef, useState } from "react";
import { useNavigate } from "@/shared/lib/router-compat";
import { useQuery } from "@tanstack/react-query";
import { useSearch } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { AppLayout } from "@/components/layout/AppLayout";
import { ProfileEditor, type ProfileVariant } from "@/components/dashboard/ProfileEditor";
import { BadgeCheck, Lock, Sparkles, HeartHandshake, ChevronDown, Check, CalendarClock, MessageCircleQuestion } from "lucide-react";
import { ErrorBoundary } from "@/components/ErrorBoundary";
import { useAuth } from "@/hooks/useAuth";
import { useUrlStyle } from "@/hooks/useUrlStyle";
import { styledProfilePath, urlStyleForAtPreference, urlStyleHasAt } from "@/lib/profile-url";
import { getVerificationState } from "@/lib/verification.functions";
import { getWorkspaceContext } from "@/lib/workspaces.functions";
import { getAccountStudioVariant, saveAccountStudioVariant } from "@/lib/ui-preferences.functions";
import { studioPageModes, verifiedTabUnlocked, type StudioPageMode } from "@/lib/studio-access";
import { getPlatformFeatures } from "@/lib/platform-features.functions";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/shared/ui/dropdown-menu";
import { IdentityVerification } from "@/components/settings/IdentityVerification";
import { BookingStudioPanel } from "@/components/imported-pages/BookingStudio";
import { StudioPagePicker, StudioSwitchLine } from "@/components/studio/StudioPagePicker";

type PageMode = StudioPageMode;

/** /studio — the dedicated Profile Hub (link-in-bio) workspace. */
export default function Studio({ initialGrid = false }: { initialGrid?: boolean } = {}) {
  const { t } = useTranslation();
  const { user, loading } = useAuth();
  const nav = useNavigate();
  // Dual identity: every member has a Privacy Alias (rout.be/u/…, the default)
  // and a Verified Profile (rout.be/…, unlocked after verification). Each tab
  // edits its own, fully separate profile; ProfileEditor is keyed by variant.
  const [variant, setVariant] = useState<ProfileVariant>("alias");
  const [pageMode, setPageMode] = useState<PageMode>("profile");
  // Bumped on every page switch from the breadcrumb picker, so the canvas shows a short sweep.
  const [switchToken, setSwitchToken] = useState(0);
  // Uitkomst van de Snapchat-koppeling (?snapchat=…) zichtbaar maken.
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const snap = params.get("snapchat");
    if (!snap) return;
    const msg: Record<string, [boolean, string]> = {
      connected: [true, t("snapStatus.connected")],
      cancelled: [false, t("snapStatus.cancelled")],
      not_configured: [false, t("snapStatus.notConfigured")],
      invalid_state: [false, t("snapStatus.expired")],
      in_use: [false, t("snapStatus.inUse")],
    };
    const [ok, text] = msg[snap] ?? [false, t("snapStatus.failed")];
    void import("sonner").then(({ toast }) => (ok ? toast.success(text) : toast.error(text)));
    params.delete("snapchat");
    const qs = params.toString();
    window.history.replaceState(null, "", `${window.location.pathname}${qs ? `?${qs}` : ""}`);
  }, [t]);
  const searchPage = (useSearch({ strict: false }) as { page?: unknown }).page;
  useEffect(() => {
    if (searchPage === "booking") setPageMode("booking");
  }, [searchPage]);
  // Onthoud per gebruiker welk profiel (privé of geverifieerd) laatst open was: meteen uit deze
  // browser, daarna bevestigd door de accountvoorkeur zodat elk toestel hetzelfde profiel opent.
  const variantKey = user ? `rout:studio-variant:${user.id}` : null;
  const variantChosen = useRef(false);
  const fetchVariant = useServerFn(getAccountStudioVariant);
  const storeVariant = useServerFn(saveAccountStudioVariant);
  useEffect(() => {
    variantChosen.current = false;
    if (!variantKey) return;
    try {
      const saved = window.localStorage.getItem(variantKey);
      if (saved === "alias" || saved === "verified") setVariant(saved);
    } catch { /* storage geblokkeerd: standaard blijft privé */ }
  }, [variantKey]);
  const accountVariant = useQuery({
    queryKey: ["studio-variant", user?.id],
    queryFn: () => fetchVariant(),
    enabled: Boolean(user),
    retry: false,
    staleTime: Infinity,
  });
  useEffect(() => {
    const saved = accountVariant.data?.variant;
    if (!saved || !variantKey || variantChosen.current) return;
    setVariant(saved);
    try { window.localStorage.setItem(variantKey, saved); } catch { /* negeren */ }
  }, [accountVariant.data, variantKey]);
  // /studio/booking (Agenda → "Afspraaktypes & beschikbaarheid") always opens the main profile,
  // the only profile that carries bookings. Declared after the stored-choice effects so it wins.
  useEffect(() => {
    if (searchPage !== "booking") return;
    variantChosen.current = true;
    setVariant("verified");
  }, [searchPage, variantKey]);
  const chooseVariant = useCallback((next: ProfileVariant) => {
    variantChosen.current = true;
    setVariant(next);
    if (!variantKey || (next !== "alias" && next !== "verified")) return;
    try { window.localStorage.setItem(variantKey, next); } catch { /* negeren */ }
    void storeVariant({ data: { variant: next } }).catch(() => { /* lokale keuze blijft gelden */ });
  }, [variantKey, storeVariant]);
  const [pages, setPages] = useState({ tipEnabled: false, qaEnabled: false, handle: "" });
  const updatePages = useCallback((next: { tipEnabled: boolean; qaEnabled: boolean; handle: string }) => setPages(next), []);
  const fetchState = useServerFn(getVerificationState);
  const state = useQuery({
    queryKey: ["verification-state", user?.id],
    queryFn: () => fetchState(),
    enabled: Boolean(user),
    retry: false,
  });
  const unlocked = verifiedTabUnlocked(state.data);
  // Platform-wide bookings switch (admin): a missing answer keeps bookings on, like the server does.
  const featuresFn = useServerFn(getPlatformFeatures);
  const features = useQuery({ queryKey: ["platform-features"], queryFn: () => featuresFn(), enabled: Boolean(user), retry: false, staleTime: 5 * 60_000 });
  const bookingsAvailable = features.data?.bookings !== false;
  const modesFor = (id: ProfileVariant) => studioPageModes({ variant: id, tipEnabled: pages.tipEnabled, qaEnabled: pages.qaEnabled, bookingsAvailable });
  // A page that the selected profile does not offer (e.g. ?page=booking on the alias) falls back to the main profile.
  const activeMode: PageMode = modesFor(variant).includes(pageMode) ? pageMode : pageMode === "booking" ? "profile" : pageMode;
  const { style: urlStyle } = useUrlStyle();
  // In workspace mode Studio means the workspace's own Profile Hub, not this person's.
  const ctxFn = useServerFn(getWorkspaceContext);
  const wsCtx = useQuery({ queryKey: ["workspace-context"], queryFn: () => ctxFn(), enabled: Boolean(user), retry: false });
  const ctxData = wsCtx.data;
  const workspaceList = ctxData?.available && Array.isArray(ctxData.workspaces) ? ctxData.workspaces : [];
  const activeWorkspace = ctxData?.activeWorkspaceId
    ? workspaceList.find((w) => w && w.id === ctxData.activeWorkspaceId)
    : undefined;
  useEffect(() => {
    if (activeWorkspace) nav(`/studio/w/${encodeURIComponent(activeWorkspace.slug)}/studio`, { replace: true });
  }, [activeWorkspace, nav]);

  useEffect(() => {
    if (!loading && !user) nav("/auth/sign-in", { replace: true });
  }, [user, loading, nav]);

  const verifiedPath = (handle: string) => styledProfilePath(handle, urlStyleForAtPreference(urlStyleHasAt(urlStyle)));
  const tabs = [
    { id: "alias" as ProfileVariant, label: t("studio.profile.alias"), hint: "rout.be/u/handle", Icon: Sparkles, locked: false },
    { id: "verified" as ProfileVariant, label: t("studio.profile.verified"), hint: "rout.be/handle", Icon: BadgeCheck, locked: !unlocked },
  ];
  const tabUrl = (id: ProfileVariant) => (pages.handle ? `rout.be${id === "alias" ? `/u/${pages.handle}` : verifiedPath(pages.handle)}` : null);

  const modeIcon = (m: PageMode, Fallback: typeof Sparkles) => m === "qa" ? MessageCircleQuestion : m === "tip" ? HeartHandshake : m === "booking" ? CalendarClock : Fallback;
  const modeLabel = (m: PageMode, fallback: string) => m === "qa" ? t("studio.anonymousQuestions") : m === "tip" ? t("studio.mode.tip") : m === "booking" ? t("studio.nav.booking") : fallback;
  const modeSuffix = (m: PageMode) => m === "qa" ? "/ask" : m === "tip" ? "/tip" : m === "booking" ? "/booking" : "";

  return (
    <AppLayout
      width="wide"
      title={t("studio.page.title")}
      description={t("studio.page.description")}
      crumbs={[{ label: "Studio", to: "/studio" }, ...(pages.handle ? [{ label: pages.handle }] : [])]}
      breadcrumbActions={
        user && !activeWorkspace && !(variant === "verified" && !unlocked) ? (
          <StudioPagePicker
            options={modesFor(variant).map((mode) => ({ value: mode, path: modeSuffix(mode) || "/", label: modeLabel(mode, t("studio.mode.profile")) }))}
            value={activeMode}
            onChange={(next) => { setPageMode(next); setSwitchToken((n) => n + 1); }}
          />
        ) : null
      }
      trustBadges
    >
      {loading || !user || activeWorkspace ? (
        <div className="flex min-h-[40vh] items-center justify-center">
          <div className="relative h-24 w-24">
            <BrandLoader label={t("studio.studio.loading")} />
          </div>
        </div>
      ) : (
        <div className="relative flex flex-1 flex-col space-y-6 pb-8">
          {/* Profile switcher: Privacy Alias and Verified Profile are two separate canvases. */}
          <div data-tour="studio-pages" role="tablist" aria-label={t("studio.mode.pages")} className="spatial-profile-tabs !mt-0 grid grid-cols-2 gap-1 rounded-lg p-1">
            {tabs.map(({ id, label, hint, Icon, locked }) => {
              const selected = variant === id;
              const select = () => { chooseVariant(id); setPageMode("profile"); };
              const trigger = <Button variant="ghost" type="button" role="tab" aria-selected={selected} aria-pressed={selected} onClick={select} className={`min-h-12 h-auto min-w-0 flex-1 md:min-h-14 justify-start gap-2 whitespace-normal rounded-lg px-3 py-2 text-left shadow-none ${selected ? "text-foreground" : "bg-transparent text-muted-foreground hover:text-foreground"}`}>
                <Icon className="size-4 shrink-0" />
                <span className="min-w-0 flex-1"><span className="block text-sm font-medium">{label}</span><span className="hidden break-all font-mono text-xs opacity-70 md:block">{selected ? tabUrl(id) ?? hint : hint}</span></span>
                {locked && <Lock className="size-3.5 shrink-0" aria-label={t("studio.common.locked")} />}
              </Button>;
              if (!selected || locked || (id !== "verified" && !pages.qaEnabled)) return <div key={id} className="flex min-w-0 flex-1">{trigger}</div>;
              return <DropdownMenu key={id}><DropdownMenuTrigger asChild><Button variant="ghost" role="tab" aria-selected aria-label={t("studio.mode.pages")} className="min-h-12 h-auto min-w-0 flex-1 md:min-h-14 justify-start gap-2 whitespace-normal rounded-lg px-3 py-2 text-left text-foreground">
                {(() => { const M = modeIcon(activeMode, Icon); return <M className="size-4 shrink-0" />; })()}<span className="min-w-0 flex-1"><span className="block text-sm font-medium">{modeLabel(activeMode, label)}</span><span className="hidden break-all font-mono text-xs opacity-70 md:block">{tabUrl(id) ?? hint}{modeSuffix(activeMode)}</span></span><ChevronDown className="size-4 shrink-0" />
              </Button></DropdownMenuTrigger><DropdownMenuContent align="start" className="w-72 max-w-[calc(100vw-24px)]">
                {modesFor(id).map(mode => { const M = modeIcon(mode, BadgeCheck); return <DropdownMenuItem key={mode} onSelect={() => setPageMode(mode)}><M className="size-4" /><span className="flex-1">{modeLabel(mode, t("studio.mode.profile"))}</span>{activeMode === mode && <Check className="size-4" />}</DropdownMenuItem>; })}
              </DropdownMenuContent></DropdownMenu>;
            })}
          </div>
          <StudioSwitchLine token={switchToken} />
          <ErrorBoundary label={t("studio.page.title")} inline>
            {variant === "verified" && !unlocked ? (
              state.isLoading ? (
                <p className="text-sm text-muted-foreground">{t("studio.common.loading")}</p>
              ) : (
                <LockedVerifiedTab />
              )
            ) : (
              <>
                {activeMode === "booking" && <BookingStudioPanel />}
                <div hidden={activeMode === "booking"}>
                  <ProfileEditor key={variant} variant={variant} initialGrid={initialGrid} pageMode={activeMode === "booking" ? "profile" : activeMode} onPagesChange={updatePages} />
                </div>
              </>
            )}
          </ErrorBoundary>
        </div>
      )}
    </AppLayout>
  );
}


function LockedVerifiedTab() {
  const { t } = useTranslation();
  return (
    <div className="mx-auto w-full max-w-2xl space-y-6 py-6">
      <div className="text-center">
        <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-full border border-border bg-muted">
          <Lock className="h-5 w-5" aria-hidden />
        </div>
        <h2 className="font-display text-2xl tracking-tight">{t("studio.profile.verified")}</h2>
        <p className="mx-auto mt-2 max-w-md text-sm text-muted-foreground">
          {t("studio.profile.unlock")}
        </p>
      </div>
      <IdentityVerification />
    </div>
  );
}
