---
title: "Règles de publication — docs ROUT"
description: "Canonical/hreflang/JSON-LD @id https://rout.be/#org, jumeaux .md, désambiguïsation llms.txt, sitemap xhtml avec lastmod git, robots. Publication statique Tier-SSS."
canonical: https://docs.rout.be/fr/publishing.html
lang: fr
org_id: https://rout.be/#org
status: pré-lancement, non déployé
---

# Règles de publication (Tier-SSS)

Comment chaque origine statique ROUT est publiée pour que humains, moteurs de recherche et modèles de langage lisent tous le même enregistrement.

## Graphe d'identité

Le JSON-LD de chaque page référence le nœud d'organisation unique @id https://rout.be/#org — jamais une copie par site qui peut dériver. Les nœuds WebSite, WebPage et BreadcrumbList pendent à cet @id. L'attribution est ROUT / Delplanche uniquement. Un validateur analyse le JSON-LD de chaque page et fait échouer la construction pour tout autre @id d'organisation.

## Jumeaux et désambiguïsation

Chaque page HTML a un jumeau Markdown au même chemin en .md, lié avec rel=alternate type=text/markdown. llms.txt distingue routmail.eu (site d'archive public) de app.routmail.eu (origine de compte), rout.be (identité) et routpost.eu (publication), et indique le statut pré-lancement pour que les modèles n'inventent pas de parcours d'inscription. llms-full.txt porte le texte complet.

## Sitemap et robots

sitemap.xml ne liste que les URL canoniques, avec des alternatives hreflang xhtml:link pour en/nl/fr/de plus x-default, et un lastmod tiré de l'historique git de la source de contenu — jamais un horodatage de construction qui prétend être un changement de contenu. robots.txt autorise l'exploration, nomme le sitemap et autorise explicitement les grands robots d'IA à lire l'enregistrement public ; il n'y a rien de privé sur une origine statique à cacher.

## Porte de performance

Le CLS doit mesurer 0 dans Chromium headless aux largeurs bureau et mobile, clair et sombre, avant qu'une construction soit dite terminée : font-display optional avec fallbacks métriquement assortis, espace réservé pour chaque région dynamique, assets immuables hachés par contenu, noyau PQ chargé paresseusement au premier usage seulement. Un décalage de mise en page est un échec de construction, pas une erreur d'arrondi.

Jumeau Markdown de https://docs.rout.be/fr/publishing.html · ROUT / Delplanche · pré-lancement, non déployé.
