# Contributing to webhook-guard

Thanks for helping make webhook handling safer.

## Setup

Requirements: Node.js 22+ and pnpm (the version is pinned in `package.json`
under `packageManager`; `corepack enable` will pick it up).

```sh
pnpm install
```

## Before opening a pull request

All of these must pass; CI runs the same checks on Node 22 and 24:

```sh
pnpm lint
pnpm format:check
pnpm build
pnpm typecheck
pnpm test
pnpm docs:build
```

## Guidelines

- The core package must stay free of runtime dependencies.
- Security-sensitive changes need tests in `tests/security`.
- Always compare secrets and signatures in constant time.
- Keep public API changes documented in `packages/docs`.

## Reporting security issues

Please do **not** open a public issue for vulnerabilities. Use GitHub's
private vulnerability reporting on the repository instead.
