## What changes and why

<!-- One or two sentences. Link the issue: Closes #123 -->

## How it was checked

- [ ] `bunx tsgo --noEmit`
- [ ] `bun run test`
- [ ] Looked at it on a phone-sized and a desktop-sized screen (add screenshots for visible changes)

## Guardrails

- [ ] Read the `AGENTS.md` of every folder touched
- [ ] Text added in all four languages (`bun scripts/i18n-audit.ts`)
- [ ] No secret, personal data or production identifier in code, tests or screenshots
- [ ] Database: only a **new** migration file, snapshot updated, function grants stated explicitly
- [ ] Row-level security, sign-in policy, the crypto worker boundary and the vault are untouched, or a design note explains the change

## Screenshots

| Phone | Desktop |
|---|---|
|  |  |
