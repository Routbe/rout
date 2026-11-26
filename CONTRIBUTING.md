# Contributing to ROUT

Thank you for helping. ROUT is free software under the [AGPL-3.0](LICENSE); by contributing you agree that your work is published under the same licence.

## Before you start

- Small fix: open a pull request directly.
- Anything larger, or anything near security, sign-in, the vault, cards or the database: open an issue first so the approach can be agreed.
- Security problems go through the [security policy](.github/SECURITY.md), never through a public issue.

## Set up

```sh
bun install
# copy the variables you need from ENVIRONMENT.md into .env.local (never commit it)
bun run dev
```

The tests need no external database: Postgres-backed tests run on PGlite.

## The rules that matter

1. Read the root `AGENTS.md` and the `AGENTS.md` of every folder you touch. They record each decision and why it was made.
2. Business rules are pure functions in `*-rules.ts`, each with a focused test.
3. Server-only code lives in `*.server.ts` and is never imported from UI modules.
4. Never weaken row-level security, the sign-in and two-factor policy, the crypto worker boundary or the proof-of-work gate without a written design note.
5. Database changes are **new** migration files only, followed by an updated snapshot. Function grants are stated explicitly.
6. Every visible text exists in Dutch, English, French and German (`bun scripts/i18n-audit.ts`).
7. No tracking, no third-party analytics, no personal data in logs.

## Before you open a pull request

```sh
bunx tsgo --noEmit
bun run test
bun run build
```

Add phone and desktop screenshots for anything visible.

## Commits

Short, imperative subject lines with the area first: `oauth: enforce pairwise default for new clients`.
