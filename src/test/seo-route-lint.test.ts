import { describe, expect, it } from "vitest";
import { docs, docHead, getDoc } from "@/lib/docs-catalog";
import { PAGE_CARDS } from "@/lib/page-cards";
import { PRESS_COPY, PRESS_LOCALES, pressHead } from "@/lib/press/press-kit";
import { brandTitle } from "@/lib/page-title";
import { DESCRIPTION_LIMITS, TITLE_LIMITS, TITLE_MAX_PX, titlePixelWidth } from "@/lib/seo/metadata-guard";

// Bing and Google report titles over 60 and descriptions outside 120–155 characters.
// Source metadata must already fit, so the runtime guard never has to cut or pad it.
type Meta = { title?: string; name?: string; property?: string; content?: string };

function metaOf(head: { meta?: Meta[] }) {
  const meta = head.meta ?? [];
  return {
    title: meta.find((m) => m.title)?.title ?? "",
    description: meta.find((m) => m.name === "description")?.content ?? "",
  };
}

function expectFits(label: string, title: string, description: string) {
  const branded = brandTitle(title);
  expect(branded, `${label}: title changes at render time`).toBe(title);
  expect(title.endsWith(" | ROUT"), `${label}: title must end with " | ROUT"`).toBe(true);
  expect(title.length, `${label}: title "${title}"`).toBeGreaterThanOrEqual(TITLE_LIMITS.min);
  expect(title.length, `${label}: title "${title}"`).toBeLessThanOrEqual(TITLE_LIMITS.max);
  expect(titlePixelWidth(title), `${label}: title "${title}" is too wide`).toBeLessThanOrEqual(TITLE_MAX_PX);
  expect(description.length, `${label}: description "${description}"`).toBeGreaterThanOrEqual(DESCRIPTION_LIMITS.min);
  expect(description.length, `${label}: description "${description}"`).toBeLessThanOrEqual(DESCRIPTION_LIMITS.max);
}

// Every language version of every MDX page (Dutch plus the translations that exist).
const allDocs = docs.flatMap((nl) =>
  (["nl", "en", "fr", "de"] as const).flatMap((locale) => {
    const doc = getDoc(nl.path, locale);
    return doc && doc.locale === locale ? [doc] : [];
  }),
);

describe("documentation pages", () => {
  it("covers the whole catalogue in every language", () => {
    expect(allDocs.length).toBeGreaterThan(200);
  });

  it.each(allDocs.map((d) => [`${d.locale} ${d.path}`, d] as const))("%s has search metadata within limits", (_label, doc) => {
    const head = docHead(doc.path, doc.locale);
    const { title, description } = metaOf(head);
    expectFits(`${doc.locale} ${doc.path}`, title, description);
  });

  it("keeps the requested support security title", () => {
    const { title } = metaOf(docHead("/support/account/security", "nl"));
    expect(title).toBe("Accountbeveiliging & Sleutels | ROUT");
  });
});

describe("main pages", () => {
  for (const [key, card] of Object.entries(PAGE_CARDS)) {
    for (const [locale, text] of Object.entries(card.text)) {
      it(`${key} (${locale}) has a description within limits`, () => {
        expect(text.description.length).toBeGreaterThanOrEqual(DESCRIPTION_LIMITS.min);
        expect(text.description.length).toBeLessThanOrEqual(DESCRIPTION_LIMITS.max);
        const branded = brandTitle(text.title);
        expect(branded.length).toBeGreaterThanOrEqual(TITLE_LIMITS.min);
        expect(branded.length).toBeLessThanOrEqual(TITLE_LIMITS.max);
      });
    }
  }
});

describe("press pages", () => {
  it.each(PRESS_LOCALES)("%s has metadata within limits and an absolute canonical", (locale) => {
    expectFits(`press ${locale}`, PRESS_COPY[locale].title, PRESS_COPY[locale].description);
    const canonical = pressHead(locale).links.find((l) => l.rel === "canonical");
    expect(canonical?.href).toMatch(/^https:\/\/rout\.be\//);
  });
});

describe("discover product pages", async () => {
  const { discoverCopy } = await import("@/lib/discover/copy");
  const { TOPIC_SLUGS } = await import("@/lib/discover/topics");
  for (const locale of ["nl", "en", "fr", "de"] as const) {
    for (const slug of TOPIC_SLUGS) {
      it(`${slug} (${locale}) has search metadata within limits`, () => {
        const { seo } = discoverCopy(locale).topics[slug];
        expectFits(`discover ${slug} ${locale}`, seo.title, seo.description);
      });
    }
  }
});
