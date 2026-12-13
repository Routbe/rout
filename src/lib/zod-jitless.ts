/**
 * Zod JIT must never run in the browser: its object-schema fastpass and
 * the `allowsEval` probe both call `new Function(...)`, which is a
 * TrustedScript sink under `require-trusted-types-for 'script'` (and an
 * eval sink under strict CSP). Setting `jitless` before any schema parse
 * removes the sink at the source instead of papering over it with a
 * Trusted Types default policy. Imported first from src/router.tsx so it
 * executes before route modules parse anything.
 */
import { z } from "zod";

export function ensureZodJitless(): void {
  z.config({ jitless: true });
}

ensureZodJitless();
