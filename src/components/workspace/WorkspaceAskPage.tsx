import { useEffect, useState } from "react";
import { Link } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { ArrowLeft, Check, Copy, Loader2, LockKeyhole, MessageCircleQuestion } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { enclave } from "@/lib/crypto-enclave/client";
import { workspaceTokenHash } from "@/lib/crypto-enclave/workspace-seal";
import { b64uDecode, b64uEncode } from "@/lib/booking-engine/sealed-booking";
import { useI18n } from "@/lib/i18n";
import { getWsAnswer, getWsAskPage, submitWsQuestion } from "@/lib/workspace-ask.functions";
import { WS_ASK_MAX_LENGTH, wsAskCanSend, wsAskSendErrorKey, wsAskStatusKey, wsAskTokenFromHash } from "@/lib/workspace-ask-view";

type Props = { data: Awaited<ReturnType<typeof getWsAskPage>>; slug: string };
type View =
  | { kind: "form" }
  | { kind: "sending" }
  | { kind: "waiting"; status: string }
  | { kind: "answered"; question: string; answer: string }
  | { kind: "error"; message: string; retry: boolean };

async function tokenHashOf(token: string): Promise<string> {
  const raw = b64uDecode(token);
  if (!raw) throw new Error("invalid");
  try {
    return b64uEncode(workspaceTokenHash(raw));
  } finally {
    raw.fill(0);
  }
}

/** Public anonymous question page of a workspace: sealed in the crypto worker, answer read via the fragment token. */
export function WorkspaceAskPage({ data, slug }: Props) {
  const { t } = useI18n();
  const [text, setText] = useState("");
  const [view, setView] = useState<View>({ kind: "form" });
  const [token, setToken] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const submit = useServerFn(submitWsQuestion);
  const fetchAnswer = useServerFn(getWsAnswer);

  useEffect(() => {
    // Read the reply token, then strip it from the address bar and
    // history (same rule as /sign): the fragment is a bearer secret,
    // it must not linger where shoulder-surfing, screenshots or a
    // copied URL can leak it. The token lives in state only;
    // copyLink rebuilds the return link from state on demand.
    const fromHash = wsAskTokenFromHash(window.location.hash);
    if (window.location.hash) {
      window.history.replaceState(null, "", window.location.pathname + window.location.search);
    }
    setToken(fromHash);
  }, []);

  useEffect(() => {
    if (!token) return;
    let stop = false;
    let timer: ReturnType<typeof setInterval> | undefined;
    const done = (v: View) => {
      if (timer) clearInterval(timer);
      setView(v);
    };
    const poll = async () => {
      try {
        const r = await fetchAnswer({ data: { tokenHash: await tokenHashOf(token) } });
        if (stop) return;
        if (!r.ok) return done({ kind: "error", message: t("wsAsk.error.link"), retry: false });
        if (r.status === "answered" && r.envelope) {
          const env = b64uDecode(r.envelope);
          if (!env) return done({ kind: "error", message: t("wsAsk.error.read"), retry: false });
          const opened = await enclave.workspaceAsk.openAnswer(token, env);
          if (stop) return;
          return done({ kind: "answered", ...opened });
        }
        setView({ kind: "waiting", status: r.status });
        if (r.status !== "open" && timer) clearInterval(timer);
      } catch {
        if (!stop) setView({ kind: "error", message: t("wsAsk.error.fetch"), retry: false });
      }
    };
    void poll();
    timer = setInterval(poll, 30_000);
    return () => { stop = true; if (timer) clearInterval(timer); };
    // t is stable per locale; a language switch must not restart polling.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token, fetchAnswer]);

  const key = data.key;
  const name = key?.name ?? slug;
  const send = async () => {
    if (!key || !wsAskCanSend(text)) return;
    setView({ kind: "sending" });
    try {
      const pk = b64uDecode(key.publicKey);
      if (!pk) throw new Error("key");
      const s = await enclave.workspaceAsk.seal(key.workspaceId, key.epoch, pk, text.trim());
      const r = await submit({
        data: {
          slug, payloadId: s.payloadId, epoch: key.epoch,
          envelope: b64uEncode(s.envelope), guestPublicKey: b64uEncode(s.guestPublicKey),
          tokenHash: b64uEncode(s.tokenHash), pow: s.pow,
        },
      });
      if (!r.ok) return setView({ kind: "error", message: t(wsAskSendErrorKey(r.reason)), retry: true });
      // Token stays in state only; never written back into the URL.
      setText("");
      setToken(s.token);
      setView({ kind: "waiting", status: "open" });
    } catch {
      setView({ kind: "error", message: t("wsAsk.error.seal"), retry: true });
    }
  };

  const copyLink = async () => {
    const href = token
      ? `${window.location.origin}${window.location.pathname}#token=${token}`
      : window.location.href;
    await navigator.clipboard.writeText(href).catch(() => undefined);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };
  const askAnother = () => {
    window.history.replaceState(null, "", window.location.pathname);
    setToken(null);
    setView({ kind: "form" });
  };

  const showForm = Boolean(key) && !token && (view.kind === "form" || view.kind === "sending");
  const used = text.trim().length;

  return (
    <main className="min-h-screen bg-background px-4 py-10 text-foreground sm:py-16">
      <div className="mx-auto w-full max-w-xl space-y-6">
        <Link to="/w/$slug" params={{ slug }} className="inline-flex min-h-11 items-center gap-2 text-sm text-muted-foreground transition-colors hover:text-foreground">
          <ArrowLeft className="h-4 w-4" aria-hidden /> {t("wsAsk.back", { name })}
        </Link>

        <header className="space-y-3">
          <span className="grid h-12 w-12 place-items-center rounded-2xl border border-border bg-card">
            <MessageCircleQuestion className="h-6 w-6" aria-hidden />
          </span>
          <h1 className="font-display text-3xl tracking-tight">{key ? t("wsAsk.title", { name }) : t("wsAsk.titleNone")}</h1>
          <p className="flex items-start gap-2 text-sm text-muted-foreground">
            <LockKeyhole className="mt-0.5 h-4 w-4 shrink-0" aria-hidden /> <span>{t("wsAsk.lead")}</span>
          </p>
        </header>

        <section className="rounded-3xl border border-border bg-card p-5 sm:p-6" aria-live="polite">
          {!key && !token && <p className="text-sm text-muted-foreground">{t("wsAsk.off")}</p>}

          {showForm && (
            <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); void send(); }}>
              <Textarea
                value={text} maxLength={WS_ASK_MAX_LENGTH} rows={6} onChange={(e) => setText(e.target.value)}
                placeholder={t("wsAsk.placeholder")} aria-label={t("wsAsk.label")} disabled={view.kind === "sending"}
                className="min-h-36 resize-y text-base"
              />
              <div className="flex flex-wrap items-center justify-between gap-3">
                <Button type="submit" className="min-h-11" disabled={view.kind === "sending" || !wsAskCanSend(text)}>
                  {view.kind === "sending" && <Loader2 className="mr-2 h-4 w-4 animate-spin" aria-hidden />}
                  {view.kind === "sending" ? t("wsAsk.sending") : t("wsAsk.send")}
                </Button>
                <span className="text-xs tabular-nums text-muted-foreground">{t("wsAsk.count", { used, max: WS_ASK_MAX_LENGTH })}</span>
              </div>
              <p className="text-xs text-muted-foreground">{t("wsAsk.noAccount")}</p>
            </form>
          )}

          {view.kind === "waiting" && (
            <div className="space-y-4">
              <p className="font-medium">{t(wsAskStatusKey(view.status))}</p>
              {view.status === "open" && (
                <>
                  <p className="text-sm text-muted-foreground">{t("wsAsk.keepLink")}</p>
                  <Button type="button" variant="outline" className="min-h-11" onClick={copyLink}>
                    {copied ? <Check className="mr-2 h-4 w-4" aria-hidden /> : <Copy className="mr-2 h-4 w-4" aria-hidden />}
                    {copied ? t("wsAsk.copied") : t("wsAsk.copyLink")}
                  </Button>
                </>
              )}
            </div>
          )}

          {view.kind === "answered" && (
            <dl className="space-y-4">
              <div>
                <dt className="text-xs uppercase tracking-wide text-muted-foreground">{t("wsAsk.yourQuestion")}</dt>
                <dd className="mt-1 whitespace-pre-wrap break-words">{view.question}</dd>
              </div>
              <div className="rounded-2xl border border-border bg-background p-4">
                <dt className="text-xs uppercase tracking-wide text-muted-foreground">{t("wsAsk.answer")}</dt>
                <dd className="mt-1 whitespace-pre-wrap break-words">{view.answer}</dd>
              </div>
            </dl>
          )}

          {view.kind === "error" && (
            <div className="space-y-3">
              <p role="alert" className="text-sm text-destructive">{view.message}</p>
              {view.retry && (
                <Button type="button" variant="outline" className="min-h-11" onClick={() => setView({ kind: "form" })}>{t("wsAsk.retry")}</Button>
              )}
            </div>
          )}

          {token && key && view.kind !== "sending" && (
            <Button type="button" variant="ghost" className="mt-4 min-h-11 px-0 text-muted-foreground hover:bg-transparent hover:text-foreground" onClick={askAnother}>
              {t("wsAsk.another")}
            </Button>
          )}
        </section>

        {data.faq.length > 0 && (
          <section className="space-y-4">
            <h2 className="font-display text-xl tracking-tight">{t("wsAsk.faq")}</h2>
            <ul className="space-y-3">
              {data.faq.map((f) => (
                <li key={f.id} className="rounded-2xl border border-border bg-card p-4">
                  <h3 className="whitespace-pre-wrap break-words font-medium">{f.question}</h3>
                  <p className="mt-2 whitespace-pre-wrap break-words text-sm text-muted-foreground">{f.answer}</p>
                </li>
              ))}
            </ul>
          </section>
        )}
      </div>
    </main>
  );
}
