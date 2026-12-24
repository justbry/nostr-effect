# blossom-effect

A [Blossom](https://github.com/hzrd149/blossom) media server, client and media sanitizer
on Effect v4. Its default profile is the Buzz media contract (`buzz-relay/src/api/media.rs`).
It powers media on the nostr-effect Durable Object relay (`relay.b4uni.com`) and the
upload screen of the B4 Uni app.

- **Server:** BUD-01 read (with Range), BUD-02 upload, BUD-12 delete, and BUD-11 kind
  24242 auth. Storage and admission are plugged in by the host.
- **Client:** `BlossomClient`, with typed errors, 429 retry and hash checks. Also the
  BUD-03 server list (kind 10063).
- **Media:** validators for JPEG, PNG, WebP, GIF and MP4/MOV, plus a sanitizer with three
  metadata modes, an inspector for the upload screen and a dependency-free browser
  location blanker.

Plan and stage history: [`docs/2026-12-24-blossom-effect-package.md`](../../docs/2026-12-24-blossom-effect-package.md).

## Contents

- [Where it sits](#where-it-sits)
- [Module map](#module-map)
- [Metadata modes](#metadata-modes)
- [Upload, read and delete](#upload-read-and-delete)
- [How `keep` cleans a photo](#how-keep-cleans-a-photo)
- [Video under `keep`](#video-under-keep)
- [Inspect and the strip report](#inspect-and-the-strip-report)
- [Usage](#usage)
- [Hosting the server](#hosting-the-server)
- [Rules for this package](#rules-for-this-package)
- [Using it from another repo](#using-it-from-another-repo)
- [Testing](#testing)

## Where it sits

```mermaid
flowchart LR
  subgraph app["B4 Uni app (buzz-school)"]
    cedar["Cedar policy<br/>picks the metadata mode"]
    ui["Upload screen<br/>inspect() + blankLocation()"]
    signer["Signer<br/>kind 24242 + ['metadata', mode]"]
  end
  subgraph lane["nostr-effect DO relay lane"]
    worker["worker.ts<br/>front Worker"]
    dobj["NostrRelayDO<br/>one per tenant"]
    r2[("R2 bucket")]
  end
  pkg["blossom-effect"]

  cedar --> ui --> signer -->|"PUT /upload"| worker
  worker -->|"authorize()"| dobj
  worker -->|"BlobStore"| r2
  pkg -. "server, auth, validate" .-> worker
  pkg -. "sanitize/location, inspect" .-> ui
```

The relay never changes the bytes it is given (BUD-02). Cleaning happens in the client
before the file is hashed and signed. The relay only checks that the result obeys the
mode it was given.

## Module map

```mermaid
flowchart LR
  subgraph S["Server"]
    direction TB
    fetch["./server/fetch<br/>toFetchHandler"] --> server["./server<br/>makeHandler"]
    server --> ops["delete · budget · hooks"]
    ops --> store["store/<br/>BlobStore · BlobIndex"]
  end
  subgraph M["Media"]
    direction TB
    sanitize["./sanitize"] --> san["sanitize/*<br/>exif · xmp · jpeg · png · webp · gif · mp4"]
    location["./sanitize/location"] --> san
    inspectE["./inspect"] --> insp["inspect/*"]
    insp --> san
    san --> validate["validate/*<br/>sniff + per-format checks"]
  end
  subgraph C["Client"]
    client["./client<br/>BlossomClient · server list"]
  end
  shared["auth · paths · range · imeta · metadata"]
  server --> validate
  server --> shared
  client --> shared
```

| Entry point | What it gives you |
|---|---|
| `blossom-effect` | everything below, re-exported |
| `./server`, `./server/fetch` | `makeHandler(opts)` as an Effect, and `toFetchHandler(opts, layer)` as a plain `fetch` handler |
| `./server/hooks` | the `Hooks` service the host implements: `authorize`, `now` |
| `./server/delete`, `./server/budget` | BUD-12 delete and the in-flight upload budget |
| `./store`, `./store/index`, `./store/memory` | the `BlobStore` and `BlobIndex` services, and an in-memory store |
| `./testing` | the store contract suite, for testing an adapter (needs `vite-plus`) |
| `./auth` | `extractBlossomAuth`, `verifyBlossomAuthEvent`, `verifyGetScope` |
| `./validate` | `sniff`, `classify`, `validateImage`, `validateMp4` |
| `./metadata` | `MetadataMode`, `metadataTag`, `requestedMode`, `effectiveMode` |
| `./sanitize` | `sanitize(bytes, { mode })`, returning bytes, `originalSha256` and a strip report |
| `./sanitize/location` | `blankLocation(bytes, mime?)`, browser-safe and with no imports from outside the package |
| `./inspect` | `inspect(bytes)`, `stripReport(before, after)` |
| `./client`, `./client/server-list` | `BlossomClient`, `BlossomClientLive`, BUD-03 helpers |
| `./paths`, `./range`, `./imeta`, `./descriptor`, `./body`, `./errors` | the small rules the server is built from |

## Metadata modes

| Mode | Photos | Video | Who may use it |
|---|---|---|---|
| `strip` (default) | no metadata at all, as in Buzz: anything with metadata is refused with 422 | H.264/AAC fast-start MP4 with no metadata | everyone |
| `keep` | camera, dates, exposure, lens, author and orientation kept; **no location** | QuickTime and phone video accepted; location atoms and timed-metadata or subtitle tracks are refused | tenants that allow `keep` |
| `keep-gps` | everything kept | everything kept | tenants that allow `keep-gps` |

The token asks for a mode and the tenant decides whether it gets it:

```mermaid
flowchart LR
  tag["token tag ['metadata', m]<br/>(none = strip)"] --> req["requestedMode(tags)"]
  env["tenant MEDIA_METADATA<br/>(unset = strip)"] --> allowed["allowed"]
  req --> eff{"allowed ≥ requested?"}
  allowed --> eff
  eff -- yes --> use["requested mode"]
  eff -- no --> strip["strip"]
```

`effectiveMode(requested, allowed)` never grants more than the tenant allows. A token that
asks for too much gets `strip`, not the tenant's ceiling. A duplicate, unknown or malformed
`metadata` tag is refused.

## Upload, read and delete

### Upload

```mermaid
sequenceDiagram
  autonumber
  participant C as Client
  participant W as Handler (front Worker)
  participant H as Hooks (relay object)
  participant S as BlobStore (R2)
  C->>W: PUT /upload, Authorization: Nostr <kind 24242>, X-SHA-256
  W->>W: verify token (verb t=upload, x, server, expiration, Schnorr)
  W->>W: reserve the upload budget (429 when full)
  W->>H: authorize({tenant, verb: upload, pubkey})
  H-->>W: role (owner / admin / member) or Denied / RateLimited
  W->>W: read body (capped), sha256 == X-SHA-256 == token x
  W->>W: validate(bytes, effectiveMode)
  W->>S: put _uploads/<sha>/<tenant>/<pubkey> (marker first)
  W->>S: put <sha>.<ext> with customMetadata
  W->>S: head own marker again (a takedown may have removed it)
  W-->>C: 200 BlobDescriptor
```

### Read

`GET` or `HEAD /media/<sha>[.ext]` needs a kind 24242 token with `t=get`. If the token
has `x` tags it may read only those blobs. If it has none, it may read any blob on the
host its `server` tag names. `Range` gives a 206 with at most 16 MiB per part; a bad
range gives 416.

### Delete (BUD-12)

Deletes use one-time tokens: the relay object records each token id, keeping it 120 s
past the proof window. The mode follows from who is asking:

| Caller | Mode | Effect |
|---|---|---|
| uploader, own blob | `uploader` | removes their marker; the bytes go to `_trash/` when no marker is left |
| tenant admin | `takedown` | removes every marker of the tenant; the bytes go to `_trash/` when none is left |
| admin, `purge` tag | `purge` | as takedown, then deletes the bytes |
| relay owner, `purge` tag | `purge-global` | deletes the bytes for every tenant |

There are no locks. Uploads and deletes order their writes so that an upload racing a
delete always wins:

```mermaid
sequenceDiagram
  participant U as Upload
  participant S as Store
  participant D as Delete
  U->>S: put marker
  D->>S: list markers for <sha>
  D->>S: move bytes to _trash (purge: hold the bytes in memory)
  D->>S: list markers again
  alt a marker appeared
    D->>S: put the bytes back ("restored")
  else no marker
    D-->>D: done ("trashed" / "purged")
  end
  U->>S: put bytes, head own marker, rewrite it if a takedown removed it
```

## How `keep` cleans a photo

Under `keep`, each format works from an allow-list, not a deny-list. Three review rounds
showed that listing the places location can hide always misses one, so now only known,
fully parsed metadata survives. The validator refuses anything else, and the sanitizer
removes it.

```mermaid
flowchart TB
  bytes["photo bytes"] --> sniffN["sniff()"]
  sniffN --> walk["walk the container<br/>JPEG segments · PNG chunks · WebP chunks · GIF blocks"]
  walk --> known{"carrier on the<br/>allow-list?"}
  known -- no --> drop1["drop<br/>(validate: 422)"]
  known -- yes --> kind{"carrier type"}
  kind -- EXIF/TIFF --> exif["rebuild IFDs from listed tags<br/>GPS, MakerNote, GeoTIFF, previews,<br/>unknown tags → gone"]
  kind -- XMP --> xmp["tokenize once; keep listed<br/>namespaces and properties;<br/>DTD or odd encoding → whole packet gone"]
  kind -- IPTC / Photoshop --> iptc["rebuild from listed datasets<br/>and resources; thumbnails gone"]
  kind -- text / comment --> text["short text with no place words: kept<br/>over 4 KB: treated as location"]
  kind -- thumbnail --> thumb["checked as a photo, same rules"]
  exif & xmp & iptc & text & thumb --> out["clean bytes"]
  out --> recheck["validate(out, keep) must pass"]
```

**Kept carriers.** JPEG: APP0 JFIF/JFXX, APP1 `Exif` and standard XMP, APP2 ICC, APP13
`Photoshop 3.0`, APP14 Adobe, COM. PNG: critical, animation and plain numeric chunks,
`eXIf`, and text chunks. WebP: `VP8`/`VP8L`/`VP8X`, `ALPH`, `ANIM`/`ANMF`, `ICCP`,
`EXIF` and `XMP `. GIF: NETSCAPE/ANIMEXTS, XMP, comments.

**Always dropped under `keep`.** GPS, MakerNote, GeoTIFF, MPF, Apple `AROT`, C2PA/JUMBF,
vendor APPn segments such as GoPro, and unknown chunks. Trailing bytes are dropped in
every mode.

`strip` and `keep-gps` outputs are byte-identical to 0.1.0 on every input in the test
corpus.

Orientation is kept in every mode. Under `strip`, a rotated photo comes back as
`needs-reencode` with its orientation, and the client re-encodes it on a canvas
(`sanitize/canvas.ts`).

## Video under `keep`

- QuickTime `.mov` is accepted and stored as `video/mp4`, with any codec, several tracks,
  and `moov` before or after `mdat`.
- Location atoms (`©xyz`, `loci`, mdta location keys, or any ISO 6709 coordinate in a
  text value or `hdlr` name) count as location.
- Any track whose handler is not `vide`, `soun` or `tmcd` counts as timed metadata,
  because GPS and subtitle tracks log location over time. The sanitizer turns the `trak`
  into a `free` box and zeroes its samples in `mdat`, so the video and audio stay
  byte-identical.
- Fragmented MP4 (`moof`, `mfra`, `sidx`, `styp`) is refused under `keep`, because
  cleaning it would silently truncate the video.

## Inspect and the strip report

`inspect(bytes)` lists what a file carries, for the upload screen. It never throws and is
bounded: at most 500 items, nesting depth 4 and a fixed byte budget.

```ts
interface Inspection {
  mime: string
  items: { category: MetadataCategory; source: string; label: string; value?: string }[]
  hasLocation: boolean // true when the relay's keep check would refuse the file
}
```

The categories are `location`, `camera`, `date`, `software`, `author`, `description`,
`colour-profile`, `orientation`, `thumbnail`, `maker-note`, `timed-metadata` and `other`.

`sanitize()` returns a `report: { removed, kept }`, the difference between inspecting the
file before and after. Show it to the user, so it is clear what was taken out:

```mermaid
flowchart LR
  f["picked file"] --> i1["inspect()"] --> warn["warning on screen<br/>if hasLocation"]
  f --> s["sanitize(f, {mode})<br/>or blankLocation(f)"] --> r["report.removed<br/>'GPS position', 'City', …"]
  s --> up["hash + sign + upload"]
```

iPhone originals report `hasLocation` because of Apple's `AROT` segment and MPF, even
without GPS. `blankLocation` removes both, so run it on every `keep` upload.

## Usage

### Browser: blank location before upload

```ts
import { blankLocation } from "blossom-effect/sanitize/location"
import { inspect } from "blossom-effect/inspect"

const before = inspect(bytes)
if (before.hasLocation) showWarning(before.items.filter((i) => i.category === "location"))

const r = blankLocation(bytes) // or blankLocation(bytes, "image/jpeg")
if (r.ok) await upload(r.bytes) // r.removed lists what went
else refuse(r.reason, r.message) // "unsupported-type" | "type-mismatch" | "invalid-image" | "location-remains"
```

`blankLocation` takes JPEG, PNG and WebP, and returns the same `Uint8Array` when there was
nothing to remove. It never throws. It imports nothing outside the package: no `effect`,
no `@noble`.

### Effect: sanitize with a mode

```ts
import { Effect } from "effect"
import { sanitize } from "blossom-effect/sanitize"

const out = yield* sanitize(bytes, { mode: "keep" })
if (out.kind === "needs-reencode") {
  // strip mode only: re-encode on a canvas with out.orientation
} else {
  out.bytes // clean bytes
  out.originalSha256 // for the NIP-94 imeta `ox` of the original
  out.report.removed // what was taken out
}
```

### Client

```ts
import { Effect } from "effect"
import { BlossomClient, BlossomClientLive } from "blossom-effect/client"

const program = Effect.gen(function* () {
  const blossom = yield* BlossomClient
  const d = yield* blossom.upload("https://relay.b4uni.com", bytes, {
    signer, // NIP-07 shape: { getPublicKey(), signEvent(template) }
    mime: "image/jpeg",
    metadata: "keep", // adds ['metadata', 'keep'] to the token
  })
  const blob = yield* blossom.get("https://relay.b4uni.com", d.sha256, { signer })
  yield* blossom.delete("https://relay.b4uni.com", d.sha256, { signer })
})

Effect.runPromise(program.pipe(Effect.provide(BlossomClientLive)))
```

Each call signs a fresh token scoped to one verb, one blob (`x`) and one server, with a
nonce and a 60 s expiry. A 429 is retried after its `Retry-After`, up to a bound. Failures
are typed: `BlossomUnauthorized`, `BlossomForbidden`, `BlossomNotFound`,
`BlossomTooLarge`, `BlossomUnsupported`, `BlossomUnprocessable`, `BlossomRateLimited`,
`BlossomServerError` and `BlossomHttpError`. `get`, and `getRange` when the server
answers 200, check the bytes against the sha256.

## Hosting the server

The handler needs three services. The host provides them as Effect layers:

```mermaid
flowchart LR
  req["Request"] --> h["makeHandler(opts)"]
  h --> hooks["Hooks<br/>authorize(tenant, verb, pubkey)<br/>now"]
  h --> bs["BlobStore<br/>head · get · put · delete · list"]
  h --> bi["BlobIndex<br/>lookup(sha256)"]
  hooks -.-> host["your membership / bans / rate limit"]
  bs -.-> r2["R2, memory, …"]
```

```ts
import { Layer } from "effect"
import { toFetchHandler } from "blossom-effect/server/fetch"
import { BlobIndexFromStore } from "blossom-effect/store/index"

const handle = toFetchHandler(
  {
    maxBytes: 32 * 1024 * 1024,
    extraHeaders: { "Access-Control-Allow-Origin": "*" },
    tenant: (url) => url.hostname,
    metadataAllowed: (tenant) => "keep", // omit for strip everywhere
  },
  Layer.mergeAll(MyHooksLive, BlobIndexFromStore.pipe(Layer.provideMerge(MyStoreLive)))
)

export default { fetch: handle }
```

`authorize` returns a role, or fails with `Denied` (answered as given), `RateLimited`
(429 with `Retry-After`), `GateResponse` (the host's own response, passed through) or
`HostUnavailable` (503, never read as a refusal). In this repo the DO relay lane
(`src/relay/backends/cloudflare/worker.ts` and `media/`) is the reference host. Its R2
adapter is `media/R2Adapter.ts`.

## Rules for this package

- **Private.** It is never published to npm. The root lists it in `devDependencies`, and
  `src/publish-boundary.test.ts` fails if any exported nostr-effect entry point reaches
  it. Inside this repo only the DO relay lane imports it.
- **Platform-neutral.** `src/` imports only `effect`, `@noble/*` and its own files
  (`test/boundary.test.ts`). It has no nostr-effect, Cloudflare, `ws`, `postgres` or
  `node:` imports; hosts plug in through Effect services. The one exception is
  `./testing`, which imports `vite-plus/test`. `./sanitize/location` imports nothing from
  outside the package at all (`test/location.test.ts`).
- **Typechecked alone** (`tsconfig.json`), without the root's Cloudflare ambient types.
- **Exact dependency versions** (effect 4.2.1, @noble/hashes 1.7.1, @noble/curves 1.8.1),
  equal to the workspace `catalog:` and checked by `test/location.test.ts`, so a consumer
  outside the workspace resolves them.
- **Bounded on hostile input.** Every parser has caps on items, depth, IFDs, text length
  and packet size, and work grows linearly with input size. The exhaustion tests in
  `test/keep-allowlist-r4.test.ts` and `test/inspect-review.test.ts` guard this.

## Using it from another repo

Releases are git tags `blossom-effect-v<version>` on `justbry/nostr-effect`. Each is cut
from a `main` commit where `pnpm run verify` passes, with `version` in this
`package.json` equal to the tag's.

```sh
git clone --branch blossom-effect-v0.1.1 --depth 1 https://github.com/justbry/nostr-effect.git vendor/nostr-effect
```

```json
{ "dependencies": { "blossom-effect": "file:vendor/nostr-effect/packages/blossom-effect" } }
```

The package ships TypeScript sources with no build step; the consumer's bundler (Vite,
esbuild) compiles them. Browser use needs no peer dependency.

| Version | Notes |
|---|---|
| 0.1.1 | `keep` works from allow-lists for photo metadata (EXIF, XMP, IPTC, Photoshop); MakerNote dropped under `keep`; faster on large metadata. **Upgrade from 0.1.0.** |
| 0.1.0 | First tag. Location could survive `keep` in crafted photos. |

## Testing

```sh
pnpm exec vp test --run packages/blossom-effect   # this package
pnpm run verify                                   # whole repo, required before a PR
BUZZ_REPO=<buzz checkout> scripts/verify-cf.sh    # DO lane + Buzz media e2e
```

- **Parity:** `strip` answers byte for byte as the frozen Buzz-era code did
  (`src/relay/backends/cloudflare/*parity*`).
- **Leak fixtures:** `test/fixtures/keep-bypass/` holds every file from three reviews
  that once kept location under `keep`. Each must be refused, and its cleaned copy must
  pass with `hasLocation` false (`test/keep-bypass-files.test.ts`). `fixtures/keep-pass/`
  holds files that must pass unchanged.
- **Real files:** `test/fixtures/ffmpeg-*.mov|mp4` and the camera fixtures check that
  ordinary phone and camera metadata survives `keep`.
- **Store contract:** `blossom-effect/testing` runs the same suite against any
  `BlobStore` adapter.
