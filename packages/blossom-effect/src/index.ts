/**
 * blossom-effect: a Blossom media server, client and media sanitizer on Effect v4.
 *
 * Stage 0 of docs/2026-12-24-blossom-effect-package.md: the workspace package
 * exists and is wired into `pnpm run verify`; nothing is exported yet. Stage 1
 * moves the validators, auth, paths, range and imeta rules here from
 * src/relay/backends/cloudflare/DoMedia*.ts without changing behaviour.
 *
 * Boundary (enforced by test/boundary.test.ts): no import of nostr-effect,
 * Cloudflare, ws, postgres or `node:` modules from src/. Hosts plug in through
 * Effect services instead.
 */
export {}
