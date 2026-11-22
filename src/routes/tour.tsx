import { canonicalLink } from "@/lib/site";
import { pathCardMeta } from "@/lib/path-cards";
import { createFileRoute } from "@tanstack/react-router";
import Page from "@/components/imported-pages/Tour";

export const Route = createFileRoute("/tour")({
  head: () => ({
    links: [canonicalLink("/tour")],
    meta: [...pathCardMeta("/tour", "nl"), 
      { title: "Rondleiding — bouw je ROUT-profiel" },
      {
        name: "description",
        content:
          "Bouw je ROUT-profiel in een paar korte stappen: kies je naam, foto, ontwerp en links. Je keuzes blijven bewaard tot je je account bevestigt.",
      },
      { property: "og:title", content: "Rondleiding — bouw je ROUT-profiel" },
      {
        property: "og:description",
        content:
          "Bouw je ROUT-profiel in een paar korte stappen: kies je naam, foto, ontwerp en links. Je keuzes blijven bewaard tot je je account bevestigt.",
      },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: Page,
});
