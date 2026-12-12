import { createFileRoute, Link } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { AlertTriangle, Bot, Check, Loader2, ShieldCheck, X } from "lucide-react";
import { useAuth } from "@/hooks/useAuth";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { RoutLogo } from "@/components/RoutLogo";
import { describeDeviceRequest, decideDeviceRequest } from "@/lib/oauth/device.functions";
import { withStepUp } from "@/components/auth/StepUpDialog";

/**
 * /oauth/device — Device Flow verification page (RFC 8628 §3.3).
 * Anti-phishing by construction: the member signs in with their own
 * session, types (or confirms) the code their device shows, sees who
 * is asking and for what, must tick that they started this themselves,
 * and only then can approve. A verification_uri_complete link merely
 * pre-fills the code — it never approves, and the warning against
 * codes sent by someone else is always on screen.
 */
export const Route = createFileRoute("/oauth/device")({
  validateSearch: (search: Record<string, unknown>) => ({
    user_code: typeof search["user_code"] === "string" ? search["user_code"] : undefined,
  }),
  head: () => ({
    meta: [{ title: "Connect a device" }, { name: "robots", content: "noindex" }],
  }),
  component: DevicePage,
});

const SCOPE_TEXT: Record<string, string> = {
  openid: "auth.scope.openid",
  offline_access: "auth.scope.offlineAccess",
  "assets:write": "auth.scope.agentAssets",
  "workspace:create": "auth.scope.agentWorkspaceCreate",
  "workspace:draft": "auth.scope.agentWorkspaceDraft",
  "profile:draft": "auth.scope.agentDraft",
  "identity:read_public": "auth.scope.agentIdentity",
};

type Prompt = {
  clientName: string;
  logoUrl: string | null;
  homepageUrl: string | null;
  selfReported: boolean;
  scopes: string[];
  resource: string | null;
  expiresAt: string;
};

function DevicePage() {
  const { t } = useTranslation();
  const search = Route.useSearch();
  const { user, loading } = useAuth();
  const describe = useServerFn(describeDeviceRequest);
  const decide = useServerFn(decideDeviceRequest);
  const [code, setCode] = useState(search.user_code ?? "");
  const [prompt, setPrompt] = useState<Prompt | null>(null);
  const [accountEmail, setAccountEmail] = useState<string | null>(null);
  const [startedByMe, setStartedByMe] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<"approved" | "denied" | null>(null);

  async function lookup() {
    setBusy(true);
    setError(null);
    try {
      const result = await describe({ data: { userCode: code } });
      if (!result.ok) {
        setPrompt(null);
        setError(t("auth.device.invalid"));
      } else {
        setPrompt(result.prompt);
        setAccountEmail(result.accountEmail);
      }
    } catch {
      setError(t("auth.device.invalid"));
    } finally {
      setBusy(false);
    }
  }

  async function act(approve: boolean) {
    setBusy(true);
    setError(null);
    try {
      // Approving demands a fresh passkey user verification (server-enforced,
      // single-use); the dialog asks for it and retries once. Deny is direct.
      const result = approve
        ? await withStepUp(() => decide({ data: { userCode: code, approve } }), "oauth_device_approve")
        : await decide({ data: { userCode: code, approve } });
      if (!result.ok) setError(t("auth.device.invalid"));
      else setDone(approve ? "approved" : "denied");
    } catch {
      setError(t("auth.device.invalid"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="mx-auto flex min-h-screen w-full max-w-md flex-col items-center justify-center gap-6 px-4 py-10">
      <RoutLogo />
      <h1 className="text-center text-2xl font-semibold">{t("auth.device.title")}</h1>

      <div className="flex w-full items-start gap-3 rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 text-sm">
        <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-600" aria-hidden />
        <p>{t("auth.device.warning")}</p>
      </div>

      {loading ? (
        <Loader2 className="h-6 w-6 animate-spin" aria-label={t("auth.device.loading")} />
      ) : !user ? (
        <div className="flex w-full flex-col items-center gap-4 text-center">
          <p className="text-sm text-muted-foreground">{t("auth.device.signInFirst")}</p>
          <Button asChild className="min-h-11 w-full">
            <Link to="/auth">{t("auth.signin")}</Link>
          </Button>
        </div>
      ) : done ? (
        <div className="flex w-full flex-col items-center gap-3 text-center">
          {done === "approved" ? (
            <Check className="h-10 w-10 text-green-600" aria-hidden />
          ) : (
            <X className="h-10 w-10 text-red-600" aria-hidden />
          )}
          <p className="font-medium">
            {done === "approved" ? t("auth.device.approved") : t("auth.device.denied")}
          </p>
          <p className="text-sm text-muted-foreground">{t("auth.device.doneHint")}</p>
        </div>
      ) : !prompt ? (
        <form
          className="flex w-full flex-col gap-4"
          onSubmit={(e) => {
            e.preventDefault();
            void lookup();
          }}
        >
          <label className="flex flex-col gap-2 text-sm font-medium">
            {t("auth.device.codeLabel")}
            <Input
              value={code}
              onChange={(e) => setCode(e.target.value.toUpperCase())}
              placeholder="XXXX-XXXX"
              autoComplete="one-time-code"
              autoCapitalize="characters"
              spellCheck={false}
              className="min-h-11 text-center font-mono text-lg tracking-widest"
            />
          </label>
          {error ? <p className="text-sm text-red-600">{error}</p> : null}
          <Button
            type="submit"
            disabled={busy || code.replace(/[\s-]/g, "").length !== 8}
            className="min-h-11 w-full"
          >
            {busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : null}
            {t("auth.device.continue")}
          </Button>
        </form>
      ) : (
        <div className="flex w-full flex-col gap-4">
          <div className="flex items-center gap-3">
            {prompt.logoUrl ? (
              <img src={prompt.logoUrl} alt="" className="h-10 w-10 rounded-lg object-cover" />
            ) : (
              <Bot className="h-10 w-10" aria-hidden />
            )}
            <div>
              <p className="font-semibold">{prompt.clientName}</p>
              {prompt.selfReported ? (
                <p className="text-xs text-muted-foreground">{t("auth.consent.selfReported")}</p>
              ) : null}
              {accountEmail ? (
                <p className="text-xs text-muted-foreground">
                  {t("auth.consent.signedIn")} {accountEmail}
                </p>
              ) : null}
            </div>
          </div>

          <div>
            <p className="mb-2 flex items-center gap-2 text-sm font-medium">
              <ShieldCheck className="h-4 w-4" aria-hidden />
              {t("auth.consent.share")}
            </p>
            <ul className="flex flex-col gap-1 text-sm">
              {prompt.scopes.map((scope) => (
                <li key={scope} className="flex items-start gap-2">
                  <Check className="mt-0.5 h-4 w-4 shrink-0 text-green-600" aria-hidden />
                  {SCOPE_TEXT[scope] ? t(SCOPE_TEXT[scope]) : scope}
                </li>
              ))}
            </ul>
            <p className="mt-2 text-xs text-muted-foreground">
              {t("auth.device.expires")} {new Date(prompt.expiresAt).toLocaleTimeString()}
            </p>
          </div>

          <label className="flex min-h-11 items-center gap-3 text-sm">
            <Checkbox
              checked={startedByMe}
              onCheckedChange={(v) => setStartedByMe(v === true)}
              aria-label={t("auth.device.startedByMe")}
            />
            {t("auth.device.startedByMe")}
          </label>

          {error ? <p className="text-sm text-red-600">{error}</p> : null}
          <div className="flex gap-3">
            <Button
              variant="outline"
              disabled={busy}
              onClick={() => void act(false)}
              className="min-h-11 flex-1"
            >
              {t("auth.consent.deny")}
            </Button>
            <Button
              disabled={busy || !startedByMe}
              onClick={() => void act(true)}
              className="min-h-11 flex-1"
            >
              {busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : null}
              {t("auth.consent.allow")}
            </Button>
          </div>
        </div>
      )}
    </main>
  );
}
