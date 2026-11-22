/**
 * A small, complete 404 document for server handlers that know a resource does not
 * exist before any page renders (unknown short links). Real HTTP 404, noindex,
 * readable without JavaScript, in the visitor's language.
 */
import { negotiateLocale, readCookieValue, type NegotiatedLocale } from "@/lib/locale-negotiation";

const COPY: Record<NegotiatedLocale, { title: string; h1: string; body: string; home: string }> = {
  nl: { title: "Pagina niet gevonden | ROUT", h1: "Deze pagina bestaat niet", body: "Deze link of code is onbekend, verlopen of verwijderd. Controleer het adres of ga naar de startpagina van ROUT.", home: "Naar rout.be" },
  en: { title: "Page not found | ROUT", h1: "This page does not exist", body: "This link or code is unknown, has expired or was removed. Check the address or go to the ROUT home page.", home: "Go to rout.be" },
  fr: { title: "Page introuvable | ROUT", h1: "Cette page n'existe pas", body: "Ce lien ou ce code est inconnu, a expiré ou a été supprimé. Vérifiez l'adresse ou allez à la page d'accueil de ROUT.", home: "Aller sur rout.be" },
  de: { title: "Seite nicht gefunden | ROUT", h1: "Diese Seite gibt es nicht", body: "Dieser Link oder Code ist unbekannt, abgelaufen oder wurde entfernt. Prüfen Sie die Adresse oder gehen Sie zur ROUT-Startseite.", home: "Zu rout.be" },
};

export function notFoundDocument(locale: NegotiatedLocale): string {
  const c = COPY[locale];
  return `<!doctype html><html lang="${locale}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${c.title}</title><meta name="robots" content="noindex, nofollow"><meta http-equiv="content-language" content="${locale}"><style>body{margin:0;min-height:100vh;display:grid;place-items:center;font-family:system-ui,sans-serif;background:#0b0b0c;color:#f4f4f5}main{max-width:32rem;padding:2rem;text-align:center}a{color:inherit}</style></head><body><main><h1>${c.h1}</h1><p>${c.body}</p><p><a href="/">${c.home}</a></p></main></body></html>`;
}

export function notFoundResponse(request: Request): Response {
  const locale = negotiateLocale({
    cookie: readCookieValue(request.headers.get("cookie") ?? "", "rout_lang"),
    acceptLanguage: request.headers.get("accept-language"),
  });
  const body = request.method === "HEAD" ? null : notFoundDocument(locale);
  return new Response(body, {
    status: 404,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "content-language": locale,
      "cache-control": "public, max-age=60",
      "x-robots-tag": "noindex, nofollow",
    },
  });
}
