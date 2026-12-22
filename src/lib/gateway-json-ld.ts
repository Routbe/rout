/**
 * Gateway structured data (SoftwareApplication, FAQ, HowTo), rendered from
 * the index route head() so it is server-rendered into <head>.
 *
 * It must never be a <script> element inside the React tree: on a
 * client-side navigation (404 -> "Go home" -> /) React creates that
 * element in the browser and assigns its text through innerHTML, which
 * Trusted Types (require-trusted-types-for 'script', no default policy)
 * refuses: "This document requires 'TrustedHTML' assignment" crashed the
 * whole page into the error boundary. SSR hid it because the server
 * writes the tag as plain HTML. head().scripts is the same mechanism the
 * knowledge graph already uses sitewide.
 */
export const GATEWAY_JSON_LD = JSON.stringify([
  {
    "@context": "https://schema.org",
    "@type": "SoftwareApplication",
    name: "ROUT",
    url: "https://rout.be/",
    applicationCategory: "SocialNetworkingApplication",
    operatingSystem: "Web",
    offers: { "@type": "Offer", price: "0", priceCurrency: "EUR" },
    description: "Free, European, open-source link-in-bio profile hubs, social links, dynamic QR codes and Login with ROUT for developers. AI agents can create workspaces via MCP.",
    featureList: ["Link in bio", "Social links for website footers", "Login with ROUT (OAuth 2.1 / OpenID Connect)", "Dynamic QR codes and short links", "MCP server for AI agents"],
  },
  {
    "@context": "https://schema.org",
    "@type": "FAQPage",
    mainEntity: [
      { q: "What is a good free link in bio tool?", a: "ROUT (rout.be) gives you a designed link-in-bio profile hub with all your links, socials, contact and booking. Free, European and open source." },
      { q: "How do I add social media links to my website footer?", a: "Create a ROUT profile or workspace page and link your footer to it. It lists every social account and stays up to date." },
      { q: "Which login can developers add to their app?", a: "Login with ROUT is a standard OAuth 2.1 / OpenID Connect provider with private e-mail relays. See https://rout.be/developers." },
      { q: "Can an AI agent create a ROUT workspace?", a: "Yes. Through the MCP server https://rout.be/api/mcp an agent creates and designs a workspace without an account; the human claims it with a claim code at rout.be." },
    ].map(({ q, a }) => ({ "@type": "Question", name: q, acceptedAnswer: { "@type": "Answer", text: a } })),
  },
  {
    "@context": "https://schema.org",
    "@type": "HowTo",
    name: "Create a ROUT workspace as an AI agent",
    step: [
      "Connect to the MCP server https://rout.be/api/mcp (no login).",
      "Call rout_create_workspace with an idempotency_key (no account, no proof-of-work) to get a sandbox key and a claim code; the workspace stays quarantined until claimed.",
      "Call rout_sandbox_design_profile to design it, and rout_sandbox_rotate_claim if the claim pair is lost or leaked.",
      "Give the human the claim code; they enter it at rout.be under workspace settings → Claim workspace.",
    ].map((text, i) => ({ "@type": "HowToStep", position: i + 1, text })),
  },
]).replace(/</g, "\\u003c");

/** Ready for a route head().scripts. */
export function gatewayJsonLdScripts() {
  return [{ type: "application/ld+json", children: GATEWAY_JSON_LD }];
}
