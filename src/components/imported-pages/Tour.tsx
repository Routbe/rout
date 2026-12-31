import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ArrowLeft, ArrowRight } from "lucide-react";
import { useNavigate } from "@/shared/lib/router-compat";
import { AppLayout } from "@/components/layout/AppLayout";
import { Button } from "@/shared/ui/button";
import { ProfileView } from "@/components/profile/ProfileView";
import { TourAccountStep } from "@/components/tour/TourAccountStep";
import { TourIntroStep } from "@/components/tour/TourIntroStep";
import { TourProfileStep, type HandleState } from "@/components/tour/TourProfileStep";
import { TourProgress } from "@/components/tour/TourProgress";
import { TourSocialsStep, TOUR_SOCIALS } from "@/components/tour/TourSocialsStep";
import { TourStyleStep } from "@/components/tour/TourStyleStep";
import { useI18n } from "@/shared/i18n";
import { checkHandleAvailability } from "@/lib/bootstrap.functions";
import { beginAuthIntent, saveTourDraftToken } from "@/lib/tour-draft.functions";
import {
  EMPTY_TOUR_DRAFT,
  LAST_TOUR_STEP,
  newTourToken,
  readLocalTourDraft,
  tourDesign,
  writeLocalTourDraft,
  type TourDraft,
} from "@/lib/tour-draft";
import { normalizeHandleForStorage } from "@/shared/lib/handle-rules";
import { strictHandleIssue } from "@/shared/lib/handle-validation";
import { DEFAULT_DISPLAY_PREFS } from "@/lib/profile-display";
import { themeOf, type ProfileBlock, type ProfileRecord } from "@/shared/lib/profile";
import { DynStyle } from "@/shared/components/DynStyle";

/**
 * /tour — de publieke rondleiding. Op desktop staan de vragen links en het
 * levende voorbeeld rechts; op mobiel staat het voorbeeld eronder.
 *
 * Elke keuze wordt lokaal én anoniem in Neon bewaard (op een willekeurig
 * token). De laatste stap stuurt naar het gewone registratievenster; na login
 * haalt /onboarding het concept met datzelfde token weer op.
 */
export default function Tour() {
  const { t } = useI18n();
  const nav = useNavigate();
  const [draft, setDraft] = useState<TourDraft>(EMPTY_TOUR_DRAFT);
  const [hydrated, setHydrated] = useState(false);
  const [handleState, setHandleState] = useState<HandleState>("idle");
  const [handleReason, setHandleReason] = useState<string | undefined>(undefined);
  const checkTimer = useRef<number | undefined>(undefined);
  const saveTimer = useRef<number | undefined>(undefined);

  const patch = useCallback((next: Partial<TourDraft>) => {
    setDraft((prev) => ({ ...prev, ...next }));
  }, []);

  // 1. Concept uit deze browser terughalen (nooit tijdens SSR) of er één starten.
  useEffect(() => {
    const local = readLocalTourDraft();
    const base = local?.token ? local : { ...(local ?? EMPTY_TOUR_DRAFT), token: newTourToken() };
    // ?handle=... komt van de claim-knop op /about: meteen door naar stap 1.
    const wanted = new URLSearchParams(window.location.search).get("handle") ?? "";
    const prefill = normalizeHandleForStorage(wanted);
    setDraft(prefill ? { ...base, handle: prefill, step: Math.max(base.step, 1) } : base);
    setHydrated(true);
  }, []);

  // 2. Autosave: altijd lokaal, en anoniem naar Neon op het concept-token.
  useEffect(() => {
    if (!hydrated || !draft.token) return;
    writeLocalTourDraft(draft);
    if (saveTimer.current) window.clearTimeout(saveTimer.current);
    saveTimer.current = window.setTimeout(() => {
      void saveTourDraftToken({ data: { token: draft.token, draft } }).catch(() => {
        /* het lokale concept blijft de bron van waarheid */
      });
    }, 800);
    return () => {
      if (saveTimer.current) window.clearTimeout(saveTimer.current);
    };
  }, [draft, hydrated]);

  // 3. Live handlecheck (debounced) tegen de database.
  const normalized = normalizeHandleForStorage(draft.handle);
  const issue = strictHandleIssue(draft.handle, { alias: true });

  useEffect(() => {
    if (checkTimer.current) window.clearTimeout(checkTimer.current);
    if (!normalized || issue) {
      setHandleState("idle");
      setHandleReason(issue ?? undefined);
      return;
    }
    setHandleState("checking");
    setHandleReason(undefined);
    checkTimer.current = window.setTimeout(() => {
      void (async () => {
        try {
          const res = await checkHandleAvailability({ data: { handle: normalized } });
          setHandleState(res.ok ? "ok" : "taken");
          setHandleReason(res.ok ? undefined : (res.reason ?? undefined));
        } catch {
          setHandleState("error");
        }
      })();
    }, 300);
    return () => {
      if (checkTimer.current) window.clearTimeout(checkTimer.current);
    };
  }, [normalized, issue]);

  const blocks: ProfileBlock[] = useMemo(
    () =>
      TOUR_SOCIALS.filter((s) => (draft.socials[s.kind] ?? "").trim() !== "").map((s) => ({
        id: `tour-${s.kind}`,
        kind: s.kind,
        label: s.label,
        value: (draft.socials[s.kind] ?? "").trim(),
      })),
    [draft.socials],
  );

  const design = useMemo(() => tourDesign(draft), [draft]);
  const preview: ProfileRecord = useMemo(
    () => ({
      id: "tour-preview",
      username: normalized || "jouwnaam12",
      display_name: draft.displayName || t("tour.preview.name"),
      tagline: draft.bio || null,
      avatar_url: draft.avatarUrl.trim() || null,
      theme: design.theme,
      card_style: design.cardStyle,
      blocks,
      verified: false,
      status: "active",
      display_prefs: { ...DEFAULT_DISPLAY_PREFS, ...design.prefs } as ProfileRecord["display_prefs"],
    }),
    [normalized, blocks, draft, design, t],
  );

  const steps = [
    t("tour.steps.intro"),
    t("tour.steps.profile"),
    t("tour.steps.socials"),
    t("tour.steps.style"),
    t("tour.steps.account"),
  ];

  const canContinue = draft.step !== 1 || handleState === "ok";

  const register = useCallback(async () => {
    // Laatste versie meteen opslaan, daarna token + bestemming in HttpOnly-cookies.
    writeLocalTourDraft(draft);
    await saveTourDraftToken({ data: { token: draft.token, draft } }).catch(() => null);
    await beginAuthIntent({ data: { draftToken: draft.token, next: "/claim" } }).catch(() => null);
    nav("/auth");
  }, [draft, nav]);

  return (
    <AppLayout
      width="wide"
      title={t("tour.meta.title")}
      description={t("tour.meta.description")}
      crumbs={[{ label: t("tour.meta.crumb") }]}
    >
      <div className="mx-auto w-full max-w-6xl space-y-6 pb-28">
        <TourProgress steps={steps} current={draft.step} />

        <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_minmax(0,24rem)] lg:items-start lg:gap-8">
          <div
            key={draft.step}
            className="rounded-3xl border border-border bg-card p-5 shadow-sm animate-in fade-in slide-in-from-bottom-3 duration-300 motion-reduce:animate-none sm:p-7"
          >
            {draft.step === 0 ? <TourIntroStep /> : null}
            {draft.step === 1 ? (
              <TourProfileStep
                handle={draft.handle}
                displayName={draft.displayName}
                bio={draft.bio}
                avatarUrl={draft.avatarUrl}
                state={handleState}
                reason={handleReason}
                onHandle={(value) => patch({ handle: value })}
                onDisplayName={(value) => patch({ displayName: value })}
                onBio={(value) => patch({ bio: value })}
                onAvatarUrl={(value) => patch({ avatarUrl: value })}
              />
            ) : null}
            {draft.step === 2 ? (
              <TourSocialsStep
                socials={draft.socials}
                onChange={(kind, value) =>
                  patch({ socials: { ...draft.socials, [kind]: value } })
                }
              />
            ) : null}
            {draft.step === 3 ? (
              <TourStyleStep value={draft.preset} onChange={(id) => patch({ preset: id })} />
            ) : null}
            {draft.step === LAST_TOUR_STEP ? (
              <TourAccountStep
                handle={normalized}
                displayName={draft.displayName}
                onRegister={register}
              />
            ) : null}
          </div>

          {/* Voorbeeld: rechts op desktop; op mobiel bovenaan als compact telefoonscherm. */}
          {draft.step > 0 ? (
            <section
              aria-label={t("tour.preview.label")}
              className="order-first space-y-2 lg:order-none lg:sticky lg:top-24"
            >
              <p className="text-xs font-medium uppercase tracking-wide text-muted-foreground">
                {t("tour.preview.label")}
              </p>
              <DynStyle style={{ background: themeOf(design.theme)?.bg }}><div
                className="mx-auto w-full max-w-sm overflow-hidden rounded-[2rem] border border-border shadow-lg transition-[background] duration-500"

              >
                <div className="max-h-[38vh] overflow-y-auto overscroll-contain lg:max-h-[70vh]">
                  <ProfileView profile={preview} free />
                </div>
              </div></DynStyle>
            </section>
          ) : null}
        </div>
      </div>

      {/* Sticky navigatiebalk (duimbereik op mobiel). */}
      <div data-bottom-bar className="fixed inset-x-0 bottom-0 z-40 border-t border-border bg-background/95 pb-[env(safe-area-inset-bottom)] backdrop-blur">
        <div className="mx-auto flex w-full max-w-6xl items-center justify-between gap-3 px-4 py-3">
          <Button
            type="button"
            variant="ghost"
            disabled={draft.step === 0}
            onClick={() => patch({ step: Math.max(0, draft.step - 1) })}
          >
            <ArrowLeft className="mr-2 h-4 w-4" aria-hidden />
            {t("tour.nav.back")}
          </Button>
          <span className="text-xs tabular-nums text-muted-foreground" aria-live="polite">
            {t("tour.nav.progress", { current: draft.step + 1, total: LAST_TOUR_STEP + 1 })}
          </span>
          <Button
            type="button"
            disabled={draft.step === LAST_TOUR_STEP || !canContinue}
            onClick={() => patch({ step: Math.min(LAST_TOUR_STEP, draft.step + 1) })}
          >
            {t("tour.nav.next")}
            <ArrowRight className="ml-2 h-4 w-4" aria-hidden />
          </Button>
        </div>
      </div>
    </AppLayout>
  );
}
