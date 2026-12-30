---
title: "Publikationsregeln — ROUT-Docs"
description: "Canonical/hreflang/JSON-LD @id https://rout.be/#org, .md-Zwillinge, llms.txt-Disambiguierung, xhtml-Sitemap mit Git-lastmod, robots. Tier-SSS-Static-Publikation."
canonical: https://docs.rout.be/de/publishing.html
lang: de
org_id: https://rout.be/#org
status: Pre-Launch, nicht deployed
---

# Publikationsregeln (Tier-SSS)

Wie jede statische ROUT-Origin veröffentlicht wird, damit Menschen, Suchmaschinen und Sprachmodelle alle denselben Datensatz lesen.

## Identitätsgraph

JSON-LD auf jeder Seite verweist auf den einen Organisationsknoten @id https://rout.be/#org — nie eine Kopie pro Site, die wegdriften kann. WebSite-, WebPage- und BreadcrumbList-Knoten hängen an dieser @id. Attribution ist nur ROUT / Delplanche. Ein Validator parst das JSON-LD jeder Seite und lässt den Build bei jeder anderen Organisations-@id fehlschlagen.

## Zwillinge und Disambiguierung

Jede HTML-Seite hat einen Markdown-Zwilling am selben Pfad mit .md, verlinkt mit rel=alternate type=text/markdown. llms.txt unterscheidet routmail.eu (öffentliche Archiv-Site) von app.routmail.eu (Konto-Origin), rout.be (Identität) und routpost.eu (Publikation) und nennt den Pre-Launch-Status, damit Modelle keinen Registrierungsablauf erfinden. llms-full.txt trägt den Volltext.

## Sitemap und robots

sitemap.xml listet nur kanonische URLs, mit xhtml:link-hreflang-Alternativen für en/nl/fr/de plus x-default, und lastmod aus der Git-Geschichte der Inhaltsquelle — nie ein Build-Zeitstempel, der so tut, als wäre er eine Inhaltsänderung. robots.txt erlaubt Crawling, benennt die Sitemap und erlaubt den großen KI-Crawlern ausdrücklich, den öffentlichen Datensatz zu lesen; auf einer statischen Origin gibt es nichts Privates zu verstecken.

## Performance-Gate

CLS muss in Headless-Chromium bei Desktop- und Mobilbreiten, hell und dunkel, 0 messen, bevor ein Build fertig heißt: font-display optional mit metrisch passenden Fallbacks, reservierter Raum für jede dynamische Region, inhaltsgehashte unveränderliche Assets, der PQ-Kernel nur lazy bei erster Nutzung geladen. Eine Layoutverschiebung ist ein Build-Fehler, kein Rundungsfehler.

Markdown-Zwilling von https://docs.rout.be/de/publishing.html · ROUT / Delplanche · Pre-Launch, nicht deployed.
