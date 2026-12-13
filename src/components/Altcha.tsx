import { useTranslation } from "react-i18next";
import { useCallback, useEffect, useState } from "react";
import { ShieldCheck, RotateCw } from "lucide-react";
import { prefetchProof, type PowAction } from "@/lib/altcha-client";

/**
 * First-party bot check (memory-hard proof-of-work). No puzzle for people: the
 * browser prepares the proof in the background while the form is filled in.
 * Forms call `takeProof()` at submit; this only warms it up and shows a quiet line.
 * With `active={false}` nothing is solved until the form flips it (the auth card does so on
 * the e-mail field's first focus); the line keeps its place so nothing shifts.
 */
export function Altcha({ className = "", active = true, action = "form" }: { className?: string; /** false: wait (e.g. until the e-mail field is focused) before solving. */ active?: boolean; /** Proof binding class; the auth card passes "auth". */ action?: PowAction }) {
  const { t } = useTranslation();
  const [state, setState] = useState<"idle" | "working" | "ready" | "error">(active ? "working" : "idle");

  const start = useCallback(() => {
    setState("working");
    prefetchProof(action)
      .then(() => setState("ready"))
      .catch(() => setState("error"));
  }, [action]);

  useEffect(() => {
    if (active) start();
  }, [start, active]);

  if (state === "error") {
    return (
      <button
        type="button"
        onClick={start}
        className={`mt-2 inline-flex items-center gap-1.5 text-xs text-muted-foreground underline-offset-2 hover:underline ${className}`}
      >
        <RotateCw className="h-3 w-3" aria-hidden />
        {t("auth.altcha.retry")}
      </button>
    );
  }

  return (
    <p className={`mt-2 flex items-center gap-1.5 text-xs text-muted-foreground ${className}`} aria-live="polite">
      <ShieldCheck className={`h-3 w-3 ${state === "ready" ? "text-primary" : "opacity-60"}`} aria-hidden />
      {t("auth.altcha.status")}
    </p>
  );
}
