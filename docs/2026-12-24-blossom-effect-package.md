# `blossom-effect`: package layout spec

Date: 2026-12-24. Status: stages 0–4 built (4a–4e, PRs #38–#46); `blossom-effect` 0.1.0 is cut as the git tag `blossom-effect-v0.1.0`, never published to npm. Follows `docs/research/2026-12-24-blossom-placement.md` (the brief), which this spec amends: the brief's placement **B** (the relay Worker serves media, the relay object answers only admission) is kept, but the media code moves out of `src/relay/backends/cloudflare/` into a workspace package, `packages/blossom-effect`, built on Effect v4.

Owner decisions this spec records (2026-12-24):

- **Where:** a workspace package inside nostr-effect, not its own repository.
- **Name:** `blossom-effect`.
- **Effect:** v4. The repository already pins `effect` `4.2.1` (`package.json`), and `BlossomService` already uses the v4 `Context.Service` API (`src/client/BlossomService.ts:119`).

**Revised 2026-12-24** after an independent review by a second model (Fable). Its corrections are marked **(review)**, and the brief records the same changes. The ones that matter most:

- the package must be a `devDependency` of the root, or nostr-effect's next npm release breaks;
- every R2 key carries the tenant;
- one authorization call per request, which also takes the exact upload slot;
- no lock and no 409 for an upload that races a delete;
- the membership gate on media needs its own enforced-membership coverage, because Buzz's media suites can only run with the gate open (stage 0 finding, below).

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
- **No npm publish** (owner decision, 2026-12-24: consumers use a git tag, see Packaging).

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
      orientation.ts      EXIF orientation read
      index.ts            sanitize(bytes, { mode }) -> Effect<Sanitized, MediaError>
                          Sanitized = { bytes } | { needsReencode: orientation }   (review)
      canvas.ts           optional browser helper: decode, rotate, re-encode via canvas  (review)
    paths.ts              parseMediaPath, isLocalMediaUrl, mediaBases
    range.ts              parseByteRange, chunk cap
    imeta.ts              validateImetaTags (pure) + verifyImetaBlobs (BlobIndex)
    store/
      BlobStore.ts        Context.Service: head/get/getRange/put/delete/list(prefix)
      BlobIndex.ts        Context.Service: meta, uploaders, public marks, tokens
      memory.ts           in-memory BlobStore + BlobIndex layers (tests, dev)
      contract.ts         reusable conformance suite for any adapter (test-only export)
    server/
      Hooks.ts            Context.Service: authorize (one host call per request), now
      budget.ts           per-isolate budget of in-flight upload bytes (review)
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

- `effect`: exact `4.2.1`, equal to the root catalog. The package lists exact versions instead of `catalog:` so a `file:` consumer outside this workspace can install it; `test/location.test.ts` checks they stay equal to the catalog.
- `@noble/hashes` `1.7.1` and `@noble/curves` `1.8.1` (exact, equal to the catalog): sha256 for the client and Schnorr verification. Verification today goes through nostr-effect's `verifyEvent` (`DoMedia.ts:19`). The package must not import nostr-effect, so it calls `@noble/curves` `schnorr.verify` itself (decided; the review agrees).
  - **(review)** The copy must also recompute the event id from the serialized event, and check every field's type, because `extractBlossomAuth` checks only that `tags` is an array (`DoMedia.ts:198-199`).
  - Test it with the BIP-340 vectors, and with a root-level differential test against nostr-effect's `verifyEvent` over valid and tampered events.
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

// store/BlobIndex.ts: everything that is not the bytes. Every method is tenant-scoped (review).
export interface BlobIndex {
  readonly lookup: (sha256: string, ext?: string) => Effect.Effect<StoredBlob | undefined, StoreError>   // mime, ext, size, dim, duration
  readonly addUploader: (tenant: string, sha256: string, pubkey: string, at: number) => Effect.Effect<void, StoreError>
  readonly removeUploader: (tenant: string, sha256: string, pubkey: string) => Effect.Effect<void, StoreError>
  readonly uploaders: (tenant: string, sha256: string) => Effect.Effect<ReadonlyArray<string>, StoreError>
  readonly anyUploader: (sha256: string) => Effect.Effect<boolean, StoreError>   // across tenants: may the bytes go?
  readonly isPublic: (tenant: string, sha256: string) => Effect.Effect<boolean, StoreError>
}

// server/Hooks.ts: what the host decides, in ONE call per request (review).
// The DO lane implements it as one internal POST to the tenant's object.
export interface AuthorizeInput {
  readonly tenant: string
  readonly verb: "get" | "upload" | "delete"
  readonly pubkey: string
  readonly attestation: Attestation
  readonly token?: { readonly id: string; readonly createdAt: number }   // delete: consumed once, kept until createdAt + 3600
}
export interface Authorized {
  readonly role: "owner" | "admin" | "member" | "open"
  readonly release?: () => void   // reserved; the upload slot is a rate count, so nothing to release today
}
export interface Hooks {
  readonly authorize: (input: AuthorizeInput) => Effect.Effect<Authorized, Denied | RateLimited | TokenReused | HostUnavailable>
  readonly now: Effect.Effect<number>
}
```

Rules carried over from the brief:

- **`HostUnavailable` answers 503 and is never read as a refusal.** The brief's rule for admission errors, from `RelayAuthority.ts:10-13`.
- **`authorize` folds three questions into one hop (review)**: admission, the exact upload slot (the object's existing `UploadLimiter`, so `Retry-After` stays exact, `DoMedia.ts:105-109`), and the signer's role plus one-time token consumption for deletes. The order is Buzz's: membership, then rate limit, then the body is read (`buzz-relay/src/api/media.rs:3678-3686`).
- **The "2 in flight" cap becomes a memory budget (review).** `budget.ts` counts declared bytes in flight per isolate and refuses with 429 past a limit. This replaces the per-key in-flight cap (`DoMedia.ts:76`), which was the only memory guard. `readBounded` peaks at about twice the body size (`DoMedia.ts:268-290`), so the budget counts each upload twice.
- **The default `BlobIndex` for R2 keeps today's blob layout.** Metadata stays on the blob's `customMetadata`, keyed `<sha256>.<ext>` (`DoMedia.ts:372-379`), so stage 1 needs no data migration.
  - **(review)** Markers carry the tenant from the first key written: `_uploads/<tenant>/<sha>/<pubkey>` and `_public/<tenant>/<sha>`.
  - `lookup` with an extension is one `get`, or one `head`, of `<sha>.<ext>`; `list` is used only for extensionless URLs.
  - Per-tenant sidecars (`_meta/<tenant>/<sha>.json`) would be a second `BlobIndex`, swapped in by layer.
- **Uploader records in the object's SQLite instead of R2 markers** is a second `BlobIndex` the hooks would serve. It is the owner's choice (brief, open question 5); R2 markers are the default.
- **`Profile`** is a plain options object passed to `makeHandler`:
  - `buzz` (default): `/media/` paths, `t=get` required, metadata refused, the `/media/upload` alias, 3600 s proof window, 30 uploads a minute (`DoMedia.ts:73-76`).
  - `blossom`: root `/<sha256>` paths, public reads allowed.

  Only `buzz` is built in stage 1.

## Wiring into nostr-effect (DO relay lane only)

| File | Change |
|---|---|
| `src/relay/backends/cloudflare/media/R2Adapter.ts` (new) | `BlobStore` and `BlobIndex` layers over the R2 binding. The only Cloudflare-typed media code. |
| `src/relay/backends/cloudflare/media/hooks.ts` (new) | `Hooks` layer. `authorize` makes one internal `POST /__internal/media/authorize` to the tenant's object with `INTERNAL_HEADER`, the pattern of `requestAdmission` (`RelayAuthority.ts:92-113`). An error or non-2xx becomes `HostUnavailable` (503). |
| `worker.ts` | Before `stubFor(...)` (`worker.ts:67`), and after the internal-path, import-door and `ALLOWED_HOSTS` checks (`:38-61`), route `isMediaRoute` to `toFetchHandler(...)`. **(review)** Also answer media `OPTIONS` preflights there, including `DELETE`, with one CORS constant shared with the object (`NostrRelayDO.ts:1121-1126,2052-2056`), because `isMediaRoute` does not match `OPTIONS` (`DoMedia.ts:479-481`). |
| `NostrRelayDO.ts` | Add `/__internal/media/authorize` next to `ADMISSION_PATH` (`:1071-1080`): admission (`:619-631`), the `UploadLimiter` slot (`:226`), the role, and a `used_media_tokens` SQLite table with expiry clean-up. **(review)** Keep the media branch (`:1155-1163`) behind an env flag for one deploy, as a rollback, then remove it. Keep `createMediaImetaModule`, now imported from `blossom-effect` with the R2 `BlobIndex` (`:393-398`). |
| `DoMedia.ts`, `DoMediaValidation.ts` | Removed once their contents move. Their tests move to the package. |
| `src/client/BlossomService.ts`, `src/wrappers/nipb7.ts` | Stay until the package is published (see Packaging). Then they become re-exports of `blossom-effect/client`. |

## Workspace changes

- `pnpm-workspace.yaml`: `packages: [".", "packages/*"]`. Today it lists only `.` (`pnpm-workspace.yaml:3-4`). Add a `catalog:` with `effect: 4.2.1` and the `@noble` pins, and move the root's own pins to `catalog:` in the same PR.
- Root `package.json`: `"blossom-effect": "workspace:*"` in **`devDependencies`**, not `dependencies` (review).
  - `pnpm pack` rewrites `workspace:*` to a concrete version, and nostr-effect publishes all of `src` (`package.json:139-143`). A runtime dependency would make the next nostr-effect release require an npm package that does not exist. Installs would fail, or pull whatever a stranger later registers under the name.
  - The DO lane still imports it at runtime, and Alchemy bundles it into the Worker from the workspace.
  - **Guard:** a check in `verify` (for example inside `release:dry-run`'s preflight) that fails when any published entry point imports `blossom-effect` while the package is private.
- **Typecheck (as built in stage 0, PR #38):** the package has its own `tsconfig.json`, which extends `tsconfig.check.json` but sets `types: ["node"]`. That drops the root's `@cloudflare/workers-types` ambient globals, so an accidental `R2Bucket` or other Cloudflare global fails to compile. The root `typecheck` script runs both projects. `tsconfig.check.json`'s `include` is unchanged, so the package is never typechecked with Cloudflare types in scope.
- **Tests:** add `packages/*/{src,test}/**/*.test.ts` to `vite.config.ts` `test.include` (today `src/**`), so `pnpm run verify` covers the package without a second runner.
- `scripts/verify-cf.sh`: the unit-test step runs `src/relay/backends/cloudflare` only (`verify-cf.sh`, "cloudflare unit tests"). Add `packages/blossom-effect`.

## Packaging

- **Stage 1 to 3: `private: true`, a dev dependency of the root** (above). nostr-effect publishes `src/**` (`package.json` `files`). The DO lane files that import `blossom-effect` ship in the tarball, but no exported entry point reaches them, so consumers never resolve the import. Nothing in the published package may change that. The guard above enforces it.
- **Consumers (owner decision, 2026-12-24):** no npm publish. A release is a git tag `blossom-effect-v<version>` on justbry/nostr-effect; a consumer such as buzz-school checks the tag out and depends on it through a `file:` path (`packages/blossom-effect/README.md`). nostr-effect's own `./nipb7` keeps its duplicated client, since a published nostr-effect cannot depend on an unpublished package.

## Stages (one PR each, each green on `verify` and `verify-cf`)

The repair of the blobs copied without metadata, which the review put before stage 0, is **done**: 223 of 223 were re-uploaded through the relay's `/upload` (buzz-school PR #2015, merged 2026-12-24), and `relay-move copy-media` now copies through the same upload (buzz-school PR #2011). No stage waits on it.

| Stage | Content | Behaviour change |
|---|---|---|
| 0 (**done**, PR #38) | Workspace plumbing: workspace globs, catalog, the package's own tsconfig, vite includes, the dev-dependency guard (`src/publish-boundary.test.ts`), an empty package with its import-boundary test. Buzz's media e2e suites run in `verify-cf.sh` with `--no-fail-fast`, one result line required per suite, and the `KNOWN_FAILURES` baseline recorded | none |
| 1 (**done**, PR #39) | Move validators, auth, paths, range and imeta. Port `DoMedia.test.ts` into the package. The relay object still serves media, by calling the package | **none** (same answers, byte for byte) |
| 2 (**done**, PR #40) | Brief placement B: `BlobStore`, `BlobIndex`, `Hooks` and the R2 adapter; `worker.ts` serves media and preflights; one `authorize` call to the object; the memory budget; the single-`get` read; the object's media branch kept behind a rollback flag | none on the wire. Media no longer runs in the object |
| 3 (**done**, PR #41) | BUD-12 delete: tenant-scoped uploader markers (written by every upload from this stage on), takedown with a hard-purge variant, one-time tokens in the object's SQLite, the no-lock race protocol, `_trash/` | new route |
| 4 (**done**, PRs #43 4a, #44 4b, #42 4c, #45 4d, #46 4e) | Client: fix and move `BlossomService` (X-SHA-256, `/media/` paths, auth on HEAD, `server` tag, base64url, typed status errors, 429 retry, no silent unsigned requests), plus `sanitize/` with WebP, the typed "needs re-encode" orientation result, and the optional canvas helper. **Also the metadata policy below:** the sanitizer's three modes, and on the relay the per-tenant setting, the signed keep tag, permissive validators and the server-side GPS check. Built as 4a photos, 4b MP4 modes, 4c `BlossomClient`, 4d phone video under keep, 4e `inspect`, the strip report and the browser `blankLocation` | client; on the relay, opt-in per tenant (unset = today's 422) |
| 5 (optional) | BUD-05 `PUT /media` with server-side sanitizing; public marks; BUD-04 mirror | new routes, behind config |

## Metadata policy (owner decision, 2026-12-24; built in stage 4)

Uploaded photos keep their metadata (camera, time, colour profile and the rest), but GPS is stripped by default. A user can opt in to keep GPS, and a parent can still choose to strip everything. The preference lives in the app (buzz-school); the relay never learns it, it only enforces what a tenant allows.

| Mode | Kept | Default |
|---|---|---|
| `strip` | nothing (today's behaviour) | no |
| `keep` | everything except location | **yes** |
| `keep-gps` | everything, location too | opt-in only |

- **Client (`sanitize/`):** `sanitize(bytes, { mode })`. `keep` removes the EXIF GPS IFD (the IFD0 `GPSInfo` pointer, tag 0x8825, and its IFD) in JPEG APP1, PNG `eXIf` and WebP `EXIF`, and the location fields of XMP (`exif:GPS*`, and the `photoshop`/`Iptc4xmpCore` location fields). The result also carries the original's sha256, for the event's `imeta` `ox` (NIP-94), so an original can be compared later. `strip` is today's full strip. Orientation handling is unchanged in every mode.
- **Relay, per tenant:** a setting (for example `MEDIA_METADATA=strip|keep|keep-gps`) names the most a tenant allows. **Unset means today's behaviour, 422 `metadata forbidden`,** so Buzz's own media e2e and the `KNOWN_FAILURES` baseline stay as they are.
- **Relay, per upload:** the signed kind 24242 upload token carries `["metadata", "keep"]` or `["metadata", "keep-gps"]`. Metadata is accepted only when the token asks and the tenant allows; otherwise 422 as today.
- **The relay checks GPS itself and does not trust the client.** Under `keep` it refuses (422) a file that still has a GPS IFD or XMP location fields. A client that forgets to strip cannot leak a location by accident.
- **Validators:** a permissive mode for JPEG, PNG, WebP and GIF that allows the metadata segments and chunks but still checks structure and the pixel-count bomb. MP4 can carry location too (`udta` `©xyz`, `meta`), so videos get the same three modes (built in 4b and 4d: under `keep`, location atoms and timed-metadata or subtitle tracks are removed; fragmented MP4 is refused).
- **Privacy:** reads are member-gated per community, not per file, so a photo kept with GPS is readable by every member of the community. The `keep-gps` opt-in in the app must say so. A narrower audience needs the per-tenant sidecar read gate or a separate bucket (brief, section 3).
- **Effort:** about 1 to 1.5 days on the relay, about half a day more on the sanitizer.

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
- **Concurrency (revised by the review):** a deferred-promise store pauses each step of a delete and an upload of the same hash, and interleaves them in every order.
  - The upload must always succeed: never a 409, and never a descriptor for bytes that are gone. Afterwards the bytes are present and the uploader is recorded.
  - The protocol: an upload writes its marker, puts the bytes if absent, then heads again and puts them again if they vanished. A delete removes its marker, lists, trashes the bytes if no marker remains, then lists again and restores them if one appeared.
  - Token replay: the second `DELETE` with the same event id gets a 401. A token with a far-future `expiration` is still forgotten after `created_at + 3600`.
- **Tenant isolation:** an admin of tenant A taking down a blob tenant B also holds removes only A's markers, and B still reads it.
- **Client against server, in process:** `BlossomClient` takes its `fetch` as a dependency, wired to `toFetchHandler(memoryLayers)`, with no network. Upload, read with range, delete, then the 429 retry and the typed errors. This is the test that would have caught today's `BlossomService` problems (no `X-SHA-256`, root paths).

### 5. workerd integration (`verify-cf.sh`, `alchemy dev`)

The relay runs locally under `alchemy dev` on workerd, with a local R2 (`verify-cf.sh`, "alchemy dev"). It exercises the real R2 binding semantics (`customMetadata`, ranged `get`, `list` prefix) and the Worker-to-object authorization hop that unit tests fake. Add a short media smoke step with `curl`:

- upload as a seeded member, then read;
- a 416 for a bad range;
- **(review)** a 403, not 401, for a non-member with a valid token (`DoMedia.ts:162`);
- a 401 with no token;
- a 503 while the import door is open;
- **(review)** a 404 for media on a host outside `ALLOWED_HOSTS`, before any R2 call;
- **(review)** a successful `DELETE` preflight;
- **(review)** pinned production data shapes: a blob without `customMetadata` answers 404, and a legacy blob with no uploader markers can be deleted only by takedown.

**(review) Load smoke.** Send several concurrent 32 MiB uploads while a WebSocket client keeps sending REQs and timing the answers. The REQs must keep being answered without a reset, and the uploads must succeed or get 429 from the budget. This is the claim the whole move rests on.

### 6. Buzz conformance (the real contract test)

- **Not run today.** `run-buzz-seeded.sh` runs only `e2e_relay` (`scripts/run-buzz-seeded.sh:32`). Buzz's three media suites never run against this relay: `e2e_media.rs`, `e2e_media_extended.rs` and `e2e_media_video.rs` in `buzz/crates/buzz-test-client/tests/`, 37 tests in all.
- **Add them** to `run-buzz-seeded.sh` in stage 0, before anything moves, and record the honest baseline in `KNOWN_FAILURES`. Thumbnails and blurhash are not generated (`DoMediaValidation.ts:10`), so some tests are expected to fail, and each one should be listed by name.
- **Baseline (stage 0, PR #38):** `e2e_media` 8/8, `e2e_media_extended` 20/22, `e2e_media_video` 7/7, `e2e_relay` 52/52. Two known failures, both environment-bound: they hard-code Buzz's dev host `localhost:3000` while the relay runs on 127.0.0.1:8788.
  - `test_auth_server_tag_correct`: a `server` tag naming another host is refused with 401 (`e2e_media_extended.rs:414`).
  - `test_ws_valid_imeta`: an imeta `url` on another host is not local (`e2e_media_extended.rs:678`).
- **Membership-enforced pass: not possible without patching test bodies (deviation from the review).** The review asked for a second pass with membership enforced. `verify-cf.sh` starts the relay without `REQUIRE_RELAY_MEMBERSHIP`. The media suites sign with fresh `Keys::generate()` keys inside each test (for example `e2e_media.rs:318`), and seed no members. So an enforced pass would fail every test, unless each test body were patched to seed its keys. `scripts/buzz-cf-seed.patch` deliberately never changes a test body (it touches only seeding helpers), so this is not done.
  - **Instead,** the Worker-to-object membership check is covered by the layer 5 smoke (stage 2): a seeded member reads, and a non-member with a valid token gets 403. The unit and handler tests (layers 1 and 4) cover it too.
- From then on, every stage has to keep that list exactly as it is. `verify-cf.sh` already fails when a listed test starts passing.
- **Why this is the best test:** it is the upstream contract, executed against the real Worker and object. It is the only layer that proves Buzz clients still work.

### Old handler against new handler (review)

While both exist (stages 1 and 2), run one request corpus through the old `handleMediaRequest` and the new handler over the same fake bucket, and compare status, headers and body exactly. The corpus covers every route, every error, ranges, and each fixture uploaded. This is what proves "byte for byte", and it is cheap because both are in-process. Remove it with the old code.

### After each deploy (owner's step)

Extend the unauthenticated check table in the brief with an authenticated member read of a known blob, run once after each production deploy.

### Optional: differential check against Buzz's Rust validator

Run the fixture corpus through both `blossom-effect/validate` and `buzz-media`'s `validate_content`, and require the same accept/refuse verdict and error class per file. It needs a tiny Rust binary in the Buzz checkout, so it belongs in `verify-cf.sh` next to the e2e suite, not in `verify`. Worth it when the validators change. **Flagged:** about half a day.

## Acceptance criteria

- **BE-1:** `pnpm run verify` covers the package: typecheck and tests, with no second runner.
- **BE-2:** Stage 1 ports the 26 `DoMedia.test.ts` tests unchanged and they pass. The old-against-new handler comparison shows no difference. The Buzz media e2e baseline (stage 0) is recorded in `KNOWN_FAILURES` and unchanged.
- **BE-3:** The package has no import of nostr-effect, Cloudflare types, `ws` or `postgres`. Enforced by a test that scans the package's imports.
- **BE-4:** Stage 2 serves every media route from `worker.ts`. A media request reaches the relay object only through the admission path, proven by a test that counts object fetches.
- **BE-5:** Every adapter passes the contract suite.
- **BE-6:** `HostUnavailable` answers 503 on every route; never 401 or 403.
- **BE-7 (stage 3):** BUD-12 delete follows the brief's revised design: tenant-scoped uploader markers, takedown with hard purge, `_trash/`, one-time tokens kept at most until `created_at + 3600`, and the no-lock race protocol. An upload never answers 409. The concurrency and tenant-isolation tests pass.
- **BE-9:** The published nostr-effect tarball imports `blossom-effect` from no exported entry point while the package is private, enforced by the guard.
- **BE-10 (stage 2):** The load smoke passes: concurrent 32 MiB uploads never reset the relay object, and its sockets keep answering.
- **BE-8 (stage 4):** Client-against-server tests in process cover upload, read, range, delete, the 429 retry and typed errors.

## Prior art: blossomflare

`github.com/iqbqioza/blossomflare` is a small Blossom server on Workers, R2, D1 and a Durable Object for each blob. It is licensed Apache-2.0 and MIT. It is not a starting point: it is not Effect, it does not speak the Buzz contract, and its storage design needs D1 and Durable Objects the package must not use. These parts are worth reading:

| Where | What to take |
|---|---|
| `src/worker/blobs.ts:300-308`, migration `0004_used_auth_events.sql` | one-time delete tokens (taken, stage 3) |
| `src/worker/coordinator.ts`, migration `0003_blob_upload_id.sql` | its upload-id conflict check: the race it handles (we solve it without a lock, above) |
| `src/worker/mirror.ts` | BUD-04 mirror, for stage 5. Read how it guards server-side fetches (private addresses, size, timeouts) before reusing anything. Not yet read |
| `src/worker/report.ts` | BUD-09 reports, if moderation reports are wanted |
| `tests/*.test.ts` | plain-Blossom edge cases, as a checklist |

Avoid its design flaw: only the first uploader of a blob is recorded (`coordinator.ts:49-62`), so the first uploader can delete media others uploaded too, and later uploaders can never delete.

## Open questions (my recommendation)

1. **Schnorr verification:** decided, in the package with `@noble/curves`, with id recomputation, field type checks, BIP-340 vectors and a differential test against `verifyEvent`.
2. **Publishing `blossom-effect`:** decided (2026-12-24): never npm; git tags `blossom-effect-v<version>` consumed through `file:`.
3. **Rate limiter after the move (changed):** the exact slot in the object through `authorize`, plus the per-isolate memory budget. The Workers Rate Limiting binding is the fallback.
4. **Where uploader records live:** R2 markers (the default), or the object's SQLite. Owner's choice; see the brief.
5. **`fast-check` for fuzzing:** optional. A seeded loop is enough to start.
6. **Differential check against Buzz's Rust validator:** in `verify-cf.sh` when the validators change.
