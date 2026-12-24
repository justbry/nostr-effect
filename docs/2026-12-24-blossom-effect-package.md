# `blossom-effect`: package layout spec

Date: 2026-12-24. Status: draft spec; nothing built. Follows `docs/research/2026-12-24-blossom-placement.md` (the brief), which this spec amends: the brief's placement **B** (the relay Worker serves media, the relay object answers only admission) is kept, but the media code moves out of `src/relay/backends/cloudflare/` into a workspace package, `packages/blossom-effect`, built on Effect v4.

Owner decisions this spec records (2026-12-24):

- **Where:** a workspace package inside nostr-effect, not its own repository.
- **Name:** `blossom-effect`.
- **Effect:** v4. The repository already pins `effect` `4.2.1` (`package.json`), and `BlossomService` already uses the v4 `Context.Service` API (`src/client/BlossomService.ts:119`).

## Goals

1. One Blossom implementation, platform-neutral, with the Buzz media contract (`buzz-relay/src/api/media.rs:3-7`) as its default profile and plain Blossom (BUD-01, 02, 04, 05, 06 and 12) as the target of later work.
2. **No behaviour change on the first move**: the 26 tests of `DoMedia.test.ts` and the Buzz e2e suite pass unchanged before any feature is added.
3. **Host-neutral.** The relay plugs in through hooks: admission, role, rate limit and one-time tokens. The package never imports relay code.
4. Storage through two interfaces, `BlobStore` and `BlobIndex`, with an in-memory implementation in the package for tests.
5. **The client and the metadata stripper live here too**, so buzz-school and the relay depend on the same rules.

## Non-goals

- **No Cloudflare code in the package.** The repository's rule allows Cloudflare only in the Durable Object relay lane (`src/relay/backends/cloudflare/**`, `CLAUDE.md`). The R2 adapter therefore stays in that lane and implements the package's interfaces structurally, as `MediaBucket` does today (`DoMedia.ts:41-60`). The package needs no `@cloudflare/workers-types`.
- **No Node storage adapter yet.** Whether the Node host serves media is still open (brief, open question). The interfaces are shaped so `node:fs` or Postgres adapters can be added later.
- **No `@effect/platform` HTTP router.** The handler is `Request -> Effect<Response>` on web-standard types, so it runs unchanged in workerd, Node 24 and tests, without pulling a platform package into the Worker bundle.
- **No npm publish yet** (see Packaging).

## Layout

```
packages/blossom-effect/
  package.json            name "blossom-effect", private: true, type module, exports map below
  tsconfig.json           extends the root compiler options; lib ESNext + DOM (web Request/Response/crypto)
  README.md               contract summary and the hook list
  src/
    index.ts              public surface (re-exports)
    errors.ts             MediaError (status + message), RateLimited, tagged errors
    types.ts              BlobDescriptor, Sniffed, StoredBlob, profile options
    auth/
      token.ts            decode `Authorization: Nostr …`, verify 24242 (verb, expiration, window, server)
      scope.ts            get/upload/delete scope (`x`, `server`)
    validate/
      sniff.ts            magic bytes, ISO-BMFF ftyp
      jpeg.ts png.ts webp.ts gif.ts mp4.ts file.ts
      index.ts            classify(bytes, route) -> { sniffed, extra }
    sanitize/
      jpeg.ts png.ts webp.ts gif.ts
      orientation.ts      EXIF orientation read (refuse when != 1)
      index.ts            sanitize(bytes, mime) -> Effect<Uint8Array, MediaError>
    paths.ts              parseMediaPath, isLocalMediaUrl, mediaBases
    range.ts              parseByteRange, chunk cap
    imeta.ts              validateImetaTags (pure) + verifyImetaBlobs (BlobIndex)
    store/
      BlobStore.ts        Context.Service: head/get/getRange/put/delete/list(prefix)
      BlobIndex.ts        Context.Service: meta, uploaders, public marks, tokens
      memory.ts           in-memory BlobStore + BlobIndex layers (tests, dev)
      contract.ts         reusable conformance suite for any adapter (test-only export)
    server/
      Hooks.ts            Context.Service: admit, roleOf, rateLimit, consumeToken, now
      routes/upload.ts    PUT /upload, PUT /media/upload
      routes/read.ts      GET|HEAD /media/<sha>[.ext|.thumb.jpg]
      routes/delete.ts    DELETE /<sha256>, DELETE /media/<sha>[.ext]   (stage 3)
      routes/mirror.ts    PUT /mirror                                    (later)
      routes/media.ts     PUT /media (BUD-05, sanitizing)                (later)
      handler.ts          isMediaRoute + makeHandler(profile) -> (Request) => Effect<Response>
      fetch.ts            toFetchHandler(layer) -> (Request) => Promise<Response>
    client/
      BlossomClient.ts    successor to src/client/BlossomService.ts (fixed; see Client)
      serverList.ts       BUD-03 kind 10063 helpers
  test/
    fixtures/             image and video corpora (with a SOURCES.md naming where each came from)
    *.test.ts
```

### Exports

```json
{
  ".": "./src/index.ts",
  "./server": "./src/server/handler.ts",
  "./client": "./src/client/BlossomClient.ts",
  "./sanitize": "./src/sanitize/index.ts",
  "./validate": "./src/validate/index.ts",
  "./store": "./src/store/BlobStore.ts",
  "./store/memory": "./src/store/memory.ts",
  "./testing": "./src/store/contract.ts"
}
```

These are source exports, like nostr-effect's own (`package.json` maps every subpath to a `.ts` file). `./sanitize` is the entry buzz-school imports. It replaces the generated copy at `packages/family-service/src/lessons/core/image.ts:1`.

### Dependencies (exact versions, per `CLAUDE.md`)

- `effect`: `catalog:`, with the root catalog pinned to `4.2.1`, so the package and the root never drift. `pnpm pack` rewrites `catalog:` (`CLAUDE.md`, Releasing).
- `@noble/hashes` `1.7.1` and `@noble/curves` `1.8.1` (through `catalog:`): sha256 for the client and Schnorr verification. Verification today goes through nostr-effect's `verifyEvent` (`DoMedia.ts:19`). The package must not import nostr-effect, so it either takes a `verify` function through `Hooks`, or calls `@noble/curves` `schnorr.verify` itself. **I recommend calling it itself.** That keeps the package standalone, and it is about 20 lines.
- No runtime dependency on nostr-effect, `ws`, `postgres` or Cloudflare.

## Services (Effect v4)

Follow the house pattern of `src/client/*Service.ts`: an interface, a `Context.Service` tag, and a `Layer.effect` for the live implementation.

```ts
// store/BlobStore.ts
export interface StoredHead { readonly key: string; readonly size: number; readonly meta?: Record<string, string> }
export interface BlobStore {
  readonly head: (key: string) => Effect.Effect<StoredHead | undefined, StoreError>
  readonly get: (key: string, range?: { offset: number; length: number }) => Effect.Effect<(StoredHead & { body: ReadableStream }) | undefined, StoreError>
  readonly put: (key: string, bytes: Uint8Array, meta: Record<string, string>) => Effect.Effect<void, StoreError>
  readonly delete: (key: string) => Effect.Effect<void, StoreError>
  readonly list: (prefix: string, limit: number) => Effect.Effect<ReadonlyArray<string>, StoreError>
}
export const BlobStore = Context.Service<BlobStore>("blossom-effect/BlobStore")

// store/BlobIndex.ts: everything that is not the bytes
export interface BlobIndex {
  readonly lookup: (sha256: string) => Effect.Effect<StoredBlob | undefined, StoreError>   // mime, ext, size, dim, duration
  readonly addUploader: (sha256: string, pubkey: string, at: number) => Effect.Effect<void, StoreError>
  readonly removeUploader: (sha256: string, pubkey: string) => Effect.Effect<{ readonly remaining: number }, StoreError>
  readonly uploaders: (sha256: string) => Effect.Effect<ReadonlyArray<string>, StoreError>
  readonly isPublic: (sha256: string) => Effect.Effect<boolean, StoreError>
}

// server/Hooks.ts: what the host decides
export interface Hooks {
  readonly admit: (pubkey: string, attestation: Attestation) => Effect.Effect<Admission, HostUnavailable>
  readonly roleOf: (pubkey: string) => Effect.Effect<"owner" | "admin" | "member" | undefined, HostUnavailable>
  readonly rateLimit: (pubkey: string, verb: "upload" | "delete") => Effect.Effect<void, RateLimited>
  readonly consumeToken: (eventId: string, expires: number) => Effect.Effect<boolean, HostUnavailable> // one-time delete tokens
  readonly now: Effect.Effect<number>
}
```

Rules carried over from the brief:

- **`HostUnavailable` answers 503 and is never read as a refusal.** The brief's rule for admission errors, from `RelayAuthority.ts:10-13`.
- **The default `BlobIndex` for R2 keeps today's layout.** Metadata stays on the blob's `customMetadata`, keyed `<sha256>.<ext>` (`DoMedia.ts:372-379`). Uploaders are `_uploads/<sha>/<pubkey>` markers and public marks are `_public/<sha>`, the brief's design. So stage 1 needs no data migration. Per-tenant sidecars (brief, open question 8) would be a second `BlobIndex`, swapped in by layer.
- **`Profile`** is a plain options object passed to `makeHandler`:
  - `buzz` (default): `/media/` paths, `t=get` required, metadata refused, the `/media/upload` alias, 3600 s proof window, 30 uploads a minute (`DoMedia.ts:73-76`).
  - `blossom`: root `/<sha256>` paths, public reads allowed.

  Only `buzz` is built in stage 1.

## Wiring into nostr-effect (DO relay lane only)

| File | Change |
|---|---|
| `src/relay/backends/cloudflare/media/R2Adapter.ts` (new) | `BlobStore` and `BlobIndex` layers over the R2 binding. The only Cloudflare-typed media code. |
| `src/relay/backends/cloudflare/media/hooks.ts` (new) | `Hooks` layer. `admit` posts to the tenant's `ADMISSION_PATH` with `INTERNAL_HEADER` (`RelayAuthority.ts:92-113`); `roleOf` and `consumeToken` use new internal paths on the relay object; `rateLimit` uses the Workers Rate Limiting binding, or the object, per the brief's open question 2. |
| `worker.ts` | Before `stubFor(...)` (`worker.ts:67`), and after the internal-path, import-door and `ALLOWED_HOSTS` checks (`:38-61`), route `isMediaRoute` to `toFetchHandler(...)`. |
| `NostrRelayDO.ts` | Drop the media branch (`:1155-1163`). Keep `createMediaImetaModule`, now imported from `blossom-effect` with the R2 `BlobIndex` (`:393-398`). Add the internal `roleOf` and `consumeToken` paths next to `ADMISSION_PATH` (`:1071-1080`). |
| `DoMedia.ts`, `DoMediaValidation.ts` | Removed once their contents move. Their tests move to the package. |
| `src/client/BlossomService.ts`, `src/wrappers/nipb7.ts` | Stay until the package is published (see Packaging). Then they become re-exports of `blossom-effect/client`. |

## Workspace changes

- `pnpm-workspace.yaml`: `packages: [".", "packages/*"]`. Today it lists only `.` (`pnpm-workspace.yaml:3-4`). Add a `catalog:` with `effect: 4.2.1` and the `@noble` pins, and move the root's own pins to `catalog:` in the same PR.
- Root `package.json`: `"blossom-effect": "workspace:*"` in `dependencies`. The DO lane imports it at runtime; Alchemy bundles it into the Worker.
- **Typecheck:** add `packages/*/src/**/*` and `packages/*/test/**/*` to `tsconfig.check.json` (`include` is only `src/**/*` today). Typechecking the package with `lib: ESNext` and no DOM catches any accidental dependence on browser-only globals beyond `Request`, `Response`, `ReadableStream` and `crypto`. Those come from `@types/node` 24.
- **Tests:** add `packages/*/{src,test}/**/*.test.ts` to `vite.config.ts` `test.include` (today `src/**`), so `pnpm run verify` covers the package without a second runner.
- `scripts/verify-cf.sh`: the unit-test step runs `src/relay/backends/cloudflare` only (`verify-cf.sh`, "cloudflare unit tests"). Add `packages/blossom-effect`.

## Packaging

- **Stage 1 to 3: `private: true`.** nostr-effect publishes `src/**` (`package.json` `files`). As long as no exported entry point imports `blossom-effect`, the published tarball stays valid without it. Only the unexported DO lane imports it today.
- **When the client moves** (stage 4), `./nipb7` would import `blossom-effect`, so `blossom-effect` must be on npm first. That means a second `pnpm run release`-style script, the same token handling and no provenance (`CLAUDE.md`, Releasing). **That is the owner's decision.** Until then, the client stays duplicated in nostr-effect.

## Stages (one PR each, each green on `verify` and `verify-cf`)

| Stage | Content | Behaviour change |
|---|---|---|
| 0 | Workspace plumbing: workspace globs, catalog, tsconfig and vite includes, an empty package with one test | none |
| 1 | Move validators, auth, paths, range and imeta. Port `DoMedia.test.ts` into the package. The relay object still serves media, by calling the package | **none** (same answers, byte for byte) |
| 2 | Brief placement B: `BlobStore`, `BlobIndex`, `Hooks` and the R2 adapter; `worker.ts` serves media; the object answers admission | none on the wire. Media no longer runs in the object |
| 3 | BUD-12 delete: uploader markers, takedown, one-time tokens, a 409 on a race, `_trash/` | new route |
| 4 | Client: fix and move `BlossomService` (X-SHA-256, `/media/` paths, auth on HEAD, `server` tag, base64url, typed status errors, 429 retry, no silent unsigned requests), plus `sanitize/` with WebP and orientation | client only |
| 5 (optional) | BUD-05 `PUT /media` with server-side sanitizing; public marks; BUD-04 mirror | new routes, behind config |

## Testing

There are six layers, from cheapest to most realistic. Layers 1 to 4 run in `pnpm run verify` on every change. Layers 5 and 6 run in `scripts/verify-cf.sh`, which is required for any change to the DO lane.

### 1. Pure unit tests (package, `vite-plus/test`)

- **Validators and auth:** the 26 tests of `DoMedia.test.ts` move over unchanged first, which is the "no behaviour change" gate of stage 1. Then add the status table: 401, 403, 404, 413, 415, 416, 422 and 429 each have a case.
- **Effects in tests:** use `Effect.runPromise` with the in-memory layers. `@effect/vitest` is not needed; `CLAUDE.md` allows only Vite Plus test imports.
- **Fixtures:** a small corpus in `test/fixtures/`:
  - JPEG with EXIF and GPS, JPEG with an ICC profile, JPEG with orientation 6;
  - PNG with `iCCP`, `eXIf` or `pHYs`;
  - WebP: simple lossy, VP8X with alpha, animated, with ICC, EXIF or XMP, and odd chunk lengths;
  - GIF with comment and application extensions;
  - MP4 with HEVC (refused) and with H.264 and AAC (accepted).

  Generate them with a script in `test/fixtures/make.ts` from tiny hand-built byte arrays, as `media_animated.rs:423-545` does, rather than checking in camera files. That keeps them small and keeps real people's metadata out of the repository.

### 2. Properties of the sanitizer and validators

- `validate(sanitize(x))` never fails with "metadata forbidden" for any fixture the sanitizer accepts.
- `sanitize(sanitize(x)) == sanitize(x)` (idempotent), and `sanitize(clean) == clean` byte for byte. Buzz tests the same, `media_animated.rs:557,571`.
- **Mutation fuzz:** flip, truncate and extend bytes of each fixture for N rounds. The validator and sanitizer only ever fail with a `MediaError`; they never throw anything else and never loop. A seeded loop is enough; `fast-check` (an exact pin, dev-only) is optional. **Flagged:** it is a new dev dependency.

### 3. Adapter contract suite (`blossom-effect/testing`)

`describeBlobStoreContract(name, makeLayer)` and `describeBlobIndexContract(...)`:

- put/head/get round trip;
- a range at the start, the middle and the end, and a suffix range;
- a list prefix that must not match `_uploads/` or `_public/`;
- metadata preserved;
- delete then head returns undefined;
- concurrent `addUploader` and `removeUploader`.

The suite runs against the in-memory layer in the package, and against an **R2 fake** in the DO lane (`MediaBucket`'s fake in `DoMedia.test.ts`). The fakes can drift from real R2, which is what layer 5 checks.

### 4. Handler tests over in-memory layers

- **Full HTTP:** a `Request` in, a `Response` out, with test `Hooks`. Admission is scripted (member, non-member, banned, host down → 503), as are roles, the rate limiter and the token store.
- **Concurrency:** a deferred-promise store that pauses a delete between "markers gone" and "bytes moved". An upload of the same hash in that gap must end with the bytes present and the uploader recorded, or with a 409. It must never return a descriptor for bytes that are gone. Token replay: the second `DELETE` with the same event id gets a 401.
- **Client against server, in process:** `BlossomClient` takes its `fetch` as a dependency, wired to `toFetchHandler(memoryLayers)`, with no network. Upload, read with range, delete, then the 429 retry and the typed errors. This is the test that would have caught today's `BlossomService` problems (no `X-SHA-256`, root paths).

### 5. workerd integration (`verify-cf.sh`, `alchemy dev`)

The relay runs locally under `alchemy dev` on workerd, with a local R2 (`verify-cf.sh`, "alchemy dev"). It exercises the real R2 binding semantics (`customMetadata`, ranged `get`, `list` prefix) and the Worker-to-object admission hop that unit tests fake. Add a short media smoke step with `curl`: upload as a seeded member, read, a 416, a 401 for a non-member, and a 503 while the import door is open.

### 6. Buzz conformance (the real contract test)

- **Not run today.** `run-buzz-seeded.sh` runs only `e2e_relay` (`scripts/run-buzz-seeded.sh:32`). Buzz's three media suites never run against this relay: `e2e_media.rs`, `e2e_media_extended.rs` and `e2e_media_video.rs` in `buzz/crates/buzz-test-client/tests/`, about 77 tests in all.
- **Add them** to `run-buzz-seeded.sh` in stage 1, before anything moves, and record the honest baseline in `KNOWN_FAILURES`. Thumbnails and blurhash are not generated (`DoMediaValidation.ts:10`), so some tests are expected to fail, and each one should be listed by name.
- From then on, every stage has to keep that list exactly as it is. `verify-cf.sh` already fails when a listed test starts passing.
- **Why this is the best test:** it is the upstream contract, executed against the real Worker and object. It is the only layer that proves Buzz clients still work.

### Optional: differential check against Buzz's Rust validator

Run the fixture corpus through both `blossom-effect/validate` and `buzz-media`'s `validate_content`, and require the same accept/refuse verdict and error class per file. It needs a tiny Rust binary in the Buzz checkout, so it belongs in `verify-cf.sh` next to the e2e suite, not in `verify`. Worth it when the validators change. **Flagged:** about half a day.

## Acceptance criteria

- **BE-1:** `pnpm run verify` covers the package: typecheck and tests, with no second runner.
- **BE-2:** Stage 1 ports the 26 `DoMedia.test.ts` tests unchanged and they pass. The Buzz media e2e baseline is recorded in `KNOWN_FAILURES` and unchanged.
- **BE-3:** The package has no import of nostr-effect, Cloudflare types, `ws` or `postgres`. Enforced by a test that scans the package's imports.
- **BE-4:** Stage 2 serves every media route from `worker.ts`. A media request reaches the relay object only through the admission path, proven by a test that counts object fetches.
- **BE-5:** Every adapter passes the contract suite.
- **BE-6:** `HostUnavailable` answers 503 on every route; never 401 or 403.
- **BE-7 (stage 3):** BUD-12 delete follows the brief's design (uploader markers, takedown, `_trash/`) plus one-time tokens and a 409 on a race. The concurrency tests pass.
- **BE-8 (stage 4):** Client-against-server tests in process cover upload, read, range, delete, the 429 retry and typed errors.

## Open questions (my recommendation)

1. **Schnorr verification:** in the package with `@noble/curves`, or through `Hooks`? I recommend the package.
2. **Publishing `blossom-effect`:** needed only when the client moves (stage 4). It is the owner's decision, because it means a second release process with no provenance.
3. **Rate limiter after the move:** the Workers Rate Limiting binding, which is approximate, or the object, which is exact. Carried over from the brief.
4. **`fast-check` for fuzzing:** optional. A seeded loop is enough to start.
5. **Differential check against Buzz's Rust validator:** in `verify-cf.sh` when the validators change.
