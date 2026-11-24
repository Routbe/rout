## Response edge
- robots.txt is served only by src/routes/robots[.]txt.ts from src/content/seo/robots.txt; never add public/robots.txt. Page-address normalisation (host, https, trailing slash, tracking parameters) lives only in originRedirect (src/lib/seo/response-edge.ts) as one 308. Why: a static file in public/ silently shadowed the route, and one hop keeps link equity.
