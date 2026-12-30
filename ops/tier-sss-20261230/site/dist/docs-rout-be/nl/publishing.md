---
title: "Publicatieregels — ROUT-docs"
description: "Canonical/hreflang/JSON-LD @id https://rout.be/#org, .md-twins, llms.txt-desambiguatie, xhtml-sitemap met git-lastmod, robots. Tier-SSS statische publicatie."
canonical: https://docs.rout.be/nl/publishing.html
lang: nl
org_id: https://rout.be/#org
status: pre-launch, niet gedeployed
---

# Publicatieregels (Tier-SSS)

Hoe elke statische ROUT-origin gepubliceerd wordt, zodat mensen, zoekmachines en taalmodellen allemaal hetzelfde record lezen.

## Identiteitsgraaf

JSON-LD op elke pagina verwijst naar de ene organisatienode @id https://rout.be/#org — nooit een kopie per site die kan wegdrijven. WebSite-, WebPage- en BreadcrumbList-nodes hangen aan die @id. Attributie is alleen ROUT / Delplanche. Een validator parst de JSON-LD van elke pagina en laat de build falen bij elke andere organisatie-@id.

## Twins en desambiguatie

Elke HTML-pagina heeft een Markdown-twin op hetzelfde pad met .md, gelinkt met rel=alternate type=text/markdown. llms.txt onderscheidt routmail.eu (publieke archiefsite) van app.routmail.eu (account-origin), rout.be (identiteit) en routpost.eu (publicatie), en vermeldt de pre-launch-status zodat modellen geen registratieflow verzinnen. llms-full.txt draagt de volledige tekst.

## Sitemap en robots

sitemap.xml vermeldt alleen canonieke URL's, met xhtml:link hreflang-alternatieven voor en/nl/fr/de plus x-default, en lastmod uit de git-geschiedenis van de inhoudsbron — nooit een build-tijdstempel dat doet alsof het een inhoudswijziging is. robots.txt staat crawlen toe, benoemt de sitemap en staat de grote AI-crawlers expliciet toe het publieke record te lezen; er is niets privés op een statische origin om te verbergen.

## Prestatiepoort

CLS moet 0 meten in headless Chromium op desktop- en mobiele breedtes, licht en donker, vóór een build klaar heet: font-display optional met metrisch passende fallbacks, gereserveerde ruimte voor elke dynamische regio, inhouds-gehashte onveranderlijke assets, de PQ-kernel alleen lazy-geladen bij eerste gebruik. Een layoutverschuiving is een build-falen, geen afrondingsfout.

Markdown-twin van https://docs.rout.be/nl/publishing.html · ROUT / Delplanche · pre-launch, niet gedeployed.
