/**
 * Open-redirect guard for /api/public/mastodon/start.
 *
 * The Fediverse lets members use any server, so the instance cannot be
 * allowlisted. Instead a link that did not come from a ROUT page never
 * redirects straight to an unknown server: the visitor first sees a ROUT
 * page naming the server and must confirm with a same-origin form POST.
 */
import { POPULAR_MASTODON_SERVERS } from "./mastodon-servers";

const KNOWN = new Set(POPULAR_MASTODON_SERVERS);

/** True when the GET may redirect immediately to the instance sign-in page. */
export function mayRedirectDirectly(instance: string, secFetchSite: string | null): boolean {
  if (KNOWN.has(instance)) return true;
  return secFetchSite === "same-origin";
}

/** True when a confirming POST really came from a ROUT page. */
export function isTrustedConfirmOrigin(
  originHeader: string | null,
  requestHost: string | null,
  isApprovedHost: (host: string) => boolean,
): boolean {
  if (!originHeader || originHeader === "null") return false;
  let host: string;
  try {
    host = new URL(originHeader).host.toLowerCase();
  } catch {
    return false;
  }
  if (requestHost && host === requestHost.toLowerCase()) return true;
  return isApprovedHost(host);
}

/**
 * JSON for an inline <script>: JSON.stringify alone does not stop a
 * string value from closing the script element, so the HTML-significant
 * characters and the JS line separators are unicode-escaped. The parsed
 * value is unchanged.
 */
function jsonForInlineScript(value: unknown): string {
  return JSON.stringify(value)
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c] as string,
  );
}

export interface ConfirmPowChallenge {
  challenge: string;
  salt: string;
  signature: string;
  tier: number;
  algorithm: string;
}

/**
 * Confirmation page shown before leaving ROUT for an unknown server.
 * When `pow` is present the page solves the memory-hard proof-of-work in
 * the first-party worker while the visitor reads, and only then enables
 * the button: registering ROUT on a brand-new instance is an outbound
 * write an unauthenticated visitor triggers, so it is never free. The
 * script carries the per-request CSP nonce; the worker URL goes through
 * the exact-match `rout-worker` Trusted Types policy.
 */
export function confirmInstancePage(input: {
  instance: string;
  next: string;
  link: boolean;
  dutch: boolean;
  pow?: ConfirmPowChallenge | null;
  nonce?: string;
}): string {
  const host = escapeHtml(input.instance);
  const t = input.dutch
    ? {
        lang: "nl",
        title: "Aanmelden via een Fediverse-server",
        body: `Je gaat ROUT verlaten om je aan te melden bij <strong>${host}</strong>. Deze server wordt niet door ROUT beheerd. Ga alleen verder als je dit adres zelf hebt gekozen en het je eigen server is.`,
        go: `Verder naar ${host}`,
        back: "Annuleren",
        working: "Botcontrole wordt voorbereid…",
        failed: "Botcontrole mislukt. Herlaad de pagina en probeer opnieuw.",
      }
    : {
        lang: "en",
        title: "Sign in with a Fediverse server",
        body: `You are about to leave ROUT to sign in at <strong>${host}</strong>. This server is not run by ROUT. Only continue if you chose this address yourself and it is your own server.`,
        go: `Continue to ${host}`,
        back: "Cancel",
        working: "Preparing the bot check…",
        failed: "Bot check failed. Reload the page and try again.",
      };
  const nonceAttr = input.nonce ? ` nonce="${escapeHtml(input.nonce)}"` : "";
  const powField = input.pow ? `<input type="hidden" name="altcha" id="altcha" value="">` : "";
  const powStatus = input.pow ? `<p id="pow-status" aria-live="polite">${t.working}</p>` : "";
  const disabled = input.pow ? " disabled" : "";
  const script = input.pow
    ? `<script${nonceAttr}>(function(){var ch=${jsonForInlineScript(input.pow)};var btn=document.getElementById("go");var field=document.getElementById("altcha");var status=document.getElementById("pow-status");function fail(){status.textContent=${jsonForInlineScript(t.failed)};}try{var policy=window.trustedTypes&&window.trustedTypes.createPolicy?window.trustedTypes.createPolicy("rout-worker",{createScriptURL:function(u){if(u!=="/workers/rout-pow.js")throw new Error("blocked");return u;}}):null;var worker=new Worker(policy?policy.createScriptURL("/workers/rout-pow.js"):"/workers/rout-pow.js",{type:"module",name:"rout-pow"});var timer=setTimeout(function(){worker.terminate();fail();},120000);worker.onmessage=function(e){clearTimeout(timer);worker.terminate();if(e.data&&typeof e.data.nonce==="string"){field.value=btoa(JSON.stringify({v:2,algorithm:ch.algorithm,challenge:ch.challenge,salt:ch.salt,signature:ch.signature,nonce:e.data.nonce}));status.textContent="";btn.disabled=false;}else fail();};worker.onerror=worker.onmessageerror=function(){clearTimeout(timer);fail();};worker.postMessage({seedHex:ch.challenge,tier:ch.tier});}catch(e){fail();}})();</script>`
    : "";
  return `<!doctype html><html lang="${t.lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>${t.title}</title><style${nonceAttr}>body{font-family:system-ui,sans-serif;max-width:32rem;margin:12vh auto;padding:0 1.25rem;line-height:1.5}form{display:flex;gap:.75rem;margin-top:1.5rem;flex-wrap:wrap}button,a{font:inherit;padding:.6rem 1rem;border-radius:.5rem;border:1px solid currentColor;background:none;color:inherit;text-decoration:none;cursor:pointer}button{font-weight:600}button:disabled{opacity:.5;cursor:wait}</style></head><body><h1>${t.title}</h1><p>${t.body}</p>${powStatus}<form method="post" action="/api/public/mastodon/start"><input type="hidden" name="instance" value="${host}"><input type="hidden" name="next" value="${escapeHtml(input.next)}"><input type="hidden" name="link" value="${input.link ? "1" : "0"}">${powField}<button type="submit" id="go"${disabled}>${t.go}</button><a href="/auth/sign-in">${t.back}</a></form>${script}</body></html>`;
}
