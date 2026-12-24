# blossom-effect

A Blossom media server, client and media sanitizer on Effect v4, with the Buzz media
contract (`buzz-relay/src/api/media.rs`) as its default profile. Plan and stages:
`docs/2026-12-24-blossom-effect-package.md`.

Entry points (`package.json` `exports`): the validators, BUD-11 auth, paths, ranges and
imeta rules; the server handler and its hooks; the BlobStore and its in-memory store and
contract suite; the metadata modes (`strip`, `keep`, `keep-gps`); the sanitizer
(`./sanitize`), the metadata inspector (`./inspect`) and the browser location blanker
(`./sanitize/location`); the Blossom client (`./client`).

Rules:

- **Private.** Never published to npm. The root lists it in `devDependencies`, and
  `src/publish-boundary.test.ts` fails if any exported nostr-effect entry point reaches it.
- **Consumed from git tags** outside this repo (owner, 2026-12-24), see below.
- **Platform-neutral.** `src/` imports only `effect`, `@noble/*` and its own files
  (`test/boundary.test.ts`), except the test-only `blossom-effect/testing` entry
  (`src/store/contract.ts`, the store contract suite), which imports `vite-plus/test`:
  a consumer that runs it needs `vite-plus` itself. No nostr-effect, Cloudflare, `ws`, `postgres` or `node:`
  imports; hosts plug in through Effect services. The R2 adapter lives in the DO relay lane.
  `./sanitize/location` imports nothing outside the package at all (`test/location.test.ts`).
- **Typechecked alone** (`tsconfig.json`), without the root's Cloudflare ambient types.
- **Exact dependency versions**, equal to the workspace `catalog:` (checked by
  `test/location.test.ts`), so a consumer outside the workspace resolves them.

## Using it from another repo

Tags are `blossom-effect-v<version>` on `justbry/nostr-effect`, cut from a commit where
`pnpm run verify` passes, with `version` in this `package.json` equal to the tag's.

```sh
git clone --branch blossom-effect-v0.1.1 --depth 1 https://github.com/justbry/nostr-effect.git vendor/nostr-effect
```

```json
{ "dependencies": { "blossom-effect": "file:vendor/nostr-effect/packages/blossom-effect" } }
```

The package ships TypeScript sources (no build step): the consumer's bundler (Vite, Bun)
compiles them. Browser use, before naming a picture by its hash:

```ts
import { blankLocation } from "blossom-effect/sanitize/location"

const r = blankLocation(bytes, "image/jpeg")
if (r.ok) upload(r.bytes) // r.removed: what went, e.g. [{ label: "GPS position", ... }]
else refuse(r.reason, r.message)
```

`blankLocation` takes JPEG, PNG and WebP, removes location (EXIF GPS, XMP and IPTC place
names, a thumbnail that carries them, bytes after the image) and keeps the rest (camera,
dates, orientation, colour profile). It needs no peer dependency: `effect` and `@noble/*`
are used only by the other entry points.
