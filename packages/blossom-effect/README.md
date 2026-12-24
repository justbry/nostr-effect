# blossom-effect

A Blossom media server, client and media sanitizer on Effect v4, with the Buzz media
contract (`buzz-relay/src/api/media.rs`) as its default profile.

Status: **stage 0** of `docs/2026-12-24-blossom-effect-package.md`. The workspace package
exists and `pnpm run verify` typechecks and tests it; it exports nothing yet. Stage 1 moves
the validators, auth, paths, range and imeta rules here from
`src/relay/backends/cloudflare/DoMedia*.ts`, with no behaviour change.

Rules:

- **Private.** Not published to npm. The root lists it in `devDependencies`, and
  `src/publish-boundary.test.ts` fails if any exported nostr-effect entry point reaches it.
- **Platform-neutral.** `src/` imports only `effect`, `@noble/*` and its own files
  (`test/boundary.test.ts`). No nostr-effect, Cloudflare, `ws`, `postgres` or `node:`
  imports; hosts plug in through Effect services. The R2 adapter lives in the DO relay lane.
- **Typechecked alone** (`tsconfig.json`), without the root's Cloudflare ambient types.
- **Shared versions** come from the workspace `catalog:` in `pnpm-workspace.yaml`.
