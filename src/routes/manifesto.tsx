import { canonicalLink } from "@/lib/site";
import { pathCardMeta } from "@/lib/path-cards";
import { createFileRoute } from "@tanstack/react-router";
import Page from "@/components/imported-pages/Manifesto";

export const Route = createFileRoute("/manifesto")({
  head: () => ({
    links: [canonicalLink("/manifesto")],
    meta: [...pathCardMeta("/manifesto", "nl"), 
      { title: "Manifest: van jou, privé en open | ROUT" },
      {
        name: "description",
        content: "Waar ROUT voor staat: eigenaarschap van je links en identiteit, privacy zonder trackers, Europese infrastructuur en open, controleerbare technologie.",
      },
      { property: "og:title", content: "Manifest: van jou, privé en open | ROUT" },
      {
        property: "og:description",
        content: "Waar ROUT voor staat: eigenaarschap van je links en identiteit, privacy zonder trackers, Europese infrastructuur en open, controleerbare technologie.",
      },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: Page,
});
