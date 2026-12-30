---
title: "Publishing rules — ROUT docs"
description: "Canonical/hreflang/JSON-LD @id https://rout.be/#org, .md twins, llms.txt disambiguation, xhtml sitemap with git lastmod, robots. Tier-SSS static publishing."
canonical: https://docs.rout.be/publishing.html
lang: en
org_id: https://rout.be/#org
status: pre-launch, not deployed
---

# Publishing rules (Tier-SSS)

How every ROUT static origin is published so humans, search engines and language models all read the same record.

## Identity graph

JSON-LD on every page references the single organisation node @id https://rout.be/#org — never a per-site copy that can drift. WebSite, WebPage and BreadcrumbList nodes hang off that @id. Attribution is ROUT / Delplanche only. A validator parses every page's JSON-LD and fails the build on any other organisation @id.

## Twins and disambiguation

Every HTML page has a Markdown twin at the same path with .md, linked with rel=alternate type=text/markdown. llms.txt disambiguates routmail.eu (public archive site) from app.routmail.eu (account origin), rout.be (identity) and routpost.eu (publishing), and states pre-launch status so models do not invent a signup flow. llms-full.txt carries the full text.

## Sitemap and robots

sitemap.xml lists canonical URLs only, with xhtml:link hreflang alternates for en/nl/fr/de plus x-default, and lastmod taken from git history of the content source — never a build timestamp pretending to be a content change. robots.txt allows crawling, names the sitemap, and explicitly allows the major AI crawlers to read the public record; there is nothing private on a static origin to hide.

## Performance gate

CLS must measure 0 in headless Chromium at desktop and mobile widths, light and dark, before a build is called done: font-display optional with metric-matched fallbacks, reserved space for every dynamic region, content-hashed immutable assets, the PQ kernel lazy-loaded on first use only. A layout shift is a build failure, not a rounding error.

Markdown twin of https://docs.rout.be/publishing.html · ROUT / Delplanche · pre-launch, not deployed.
