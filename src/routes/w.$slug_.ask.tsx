import i18next from "i18next";
import { createFileRoute } from "@tanstack/react-router";
import { getWsAskPage } from "@/lib/workspace-ask.functions";
import { WorkspaceAskPage } from "@/components/workspace/WorkspaceAskPage";
import { canonicalLinks, jsonLdScript } from "@/lib/social-meta";
import { fitTitle } from "@/lib/seo/title-width";

export const Route = createFileRoute("/w/$slug_/ask")({
  loader: ({ params }) => getWsAskPage({ data: { slug: params.slug } }),
  head: ({ params, loaderData }) => {
    const name = loaderData?.key?.name ?? params.slug;
    const title = fitTitle(i18next.t("wsAsk.metaTitle", { name }));
    const description = i18next.t("wsAsk.metaDescription", { name });
    const faq = loaderData?.faq ?? [];
    // Nothing to read and nothing to ask: keep the empty page out of search results.
    const empty = !loaderData?.key && faq.length === 0;
    return {
      meta: [
        { title },
        { name: "description", content: description },
        { property: "og:title", content: title },
        { property: "og:description", content: description },
        { property: "og:type", content: "website" },
        { name: "twitter:card", content: "summary" },
        ...(empty ? [{ name: "robots", content: "noindex" }] : []),
      ],
      links: canonicalLinks(`/w/${params.slug.toLowerCase()}/ask`),
      scripts: faq.length
        ? jsonLdScript({
            "@context": "https://schema.org",
            "@type": "FAQPage",
            mainEntity: faq.map((f) => ({
              "@type": "Question",
              name: f.question,
              acceptedAnswer: { "@type": "Answer", text: f.answer },
            })),
          })
        : [],
    };
  },
  component: () => <WorkspaceAskPage data={Route.useLoaderData()} slug={Route.useParams().slug} />,
});
