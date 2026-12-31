import { createFileRoute, Link, notFound } from "@tanstack/react-router";
import { HandHeart, MessageCircleQuestion } from "lucide-react";
import { getPublicWorkspace } from "@/lib/workspace-public.functions";
import { getPublicWsSupport } from "@/lib/workspace-support.functions";
import { getWsAskPage } from "@/lib/workspace-ask.functions";
import { getPublicWorkspaceTrust } from "@/lib/org-attestation/attestation.functions";
import { WorkspaceTrustBadge, type PublicTrust } from "@/components/workspace/WorkspaceTrustBadge";
import { useI18n } from "@/shared/i18n";
import { seedWorkspaceStudio, workspaceProfileRecord } from "@/lib/workspace-studio";
import { ProfileView } from "@/components/profile/ProfileView";
import { workspacePublicPath } from "@/lib/workspace-rules";
import { jsonLdScript } from "@/lib/social-meta";

export const Route = createFileRoute("/w/$slug")({
  loader: async ({ params }) => {
    const [ws, support, ask, trust] = await Promise.all([
      getPublicWorkspace({ data: { slug: params.slug } }),
      getPublicWsSupport({ data: { slug: params.slug } }).catch(() => null),
      getWsAskPage({ data: { slug: params.slug } }).catch(() => null),
      // Absent until db/0300 is live: the badge then simply does not render.
      getPublicWorkspaceTrust({ data: { slug: params.slug } }).catch(() => null) as Promise<PublicTrust>,
    ]);
    if (!ws) throw notFound();
    // The support link appears only while the workspace's own page is active and eligible.
    // The question link appears while questions are open or published answers exist.
    return { ...ws, supportAvailable: Boolean(support), askAvailable: Boolean(ask?.key) || (ask?.faq.length ?? 0) > 0, trust: trust ?? null };
  },
  head: ({ loaderData }) => {
    const title = loaderData ? `${loaderData.name} op ROUT` : "Workspace niet gevonden — ROUT";
    const description = loaderData
      ? (loaderData.studio?.tagline || loaderData.hub?.tagline || `Officiële ROUT-pagina van ${loaderData.name}: links, QR-codes en contact.`)
      : "Deze workspace bestaat niet of is niet openbaar.";
    return {
      meta: [
        { title },
        { name: "description", content: description },
        { property: "og:title", content: title },
        { property: "og:description", content: description },
        { property: "og:type", content: "profile" },
        { name: "twitter:card", content: loaderData ? "summary_large_image" : "summary" },
        ...(loaderData ? [
          { property: "og:image", content: `https://rout.be/api/public/og/${loaderData.slug}.png?space=workspace` },
          { name: "twitter:image", content: `https://rout.be/api/public/og/${loaderData.slug}.png?space=workspace` },
        ] : []),
        ...(loaderData ? [] : [{ name: "robots", content: "noindex" }]),
      ],
      // rel="me" lets Mastodon show the blue check for this page.
      links: (loaderData?.relMe ?? []).map((href) => ({ rel: "me", href })),
      scripts: loaderData
        ? jsonLdScript({
            "@context": "https://schema.org",
            "@type": "Organization",
            name: loaderData.name,
            url: `https://rout.be/w/${loaderData.slug}`,
            description,
            ...(loaderData.relMe?.length ? { sameAs: loaderData.relMe } : {}),
          })
        : [],
    };
  },
  component: WorkspacePage,
});

function WorkspacePage() {
  const ws = Route.useLoaderData();
  const { t } = useI18n();
  // Eén renderer: gepubliceerde Studio-pagina, of on-the-fly opgebouwd uit
  // naam, intro en bestaande links — altijd via dezelfde ProfileView.
  const payload = ws.studio ?? seedWorkspaceStudio({ slug: ws.slug, name: ws.name, avatarUrl: ws.avatarUrl }, ws.hub);
  if (!ws.studio && !payload.tagline && ws.description) payload.tagline = ws.description.slice(0, 240);
  return (
    <main className="min-h-screen bg-background">
      <ProfileView profile={workspaceProfileRecord(ws.slug, payload)} free={!ws.domainVerified} publicPath={workspacePublicPath(ws.slug, { name: ws.domain, verified: ws.domainVerified })} />
      <div className="px-4"><WorkspaceTrustBadge trust={ws.trust} /></div>
      {(ws.supportAvailable || ws.askAvailable) && (
        <nav className="flex flex-wrap justify-center gap-3 px-4 pb-12">
          {ws.askAvailable && (
            <Link to="/w/$slug/ask" params={{ slug: ws.slug }} className="inline-flex min-h-11 items-center gap-2 rounded-full border border-border bg-card px-5 text-sm font-medium text-foreground transition-colors hover:border-foreground/40">
              <MessageCircleQuestion className="h-4 w-4" aria-hidden /> {t("wsAsk.link")}
            </Link>
          )}
          {ws.supportAvailable && (
            <Link to="/w/$slug/support" params={{ slug: ws.slug }} className="inline-flex min-h-11 items-center gap-2 rounded-full border border-border bg-card px-5 text-sm font-medium text-foreground transition-colors hover:border-foreground/40">
              <HandHeart className="h-4 w-4" aria-hidden /> {t("wsSupport.link")}
            </Link>
          )}
        </nav>
      )}
    </main>
  );
}
