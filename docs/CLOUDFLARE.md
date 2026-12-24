# Cloudflare Deployment Guide

This document covers deploying nostr-effect relay to Cloudflare Workers using Durable Objects with built-in SQLite storage.

## Why Durable Objects?

Durable Objects (DOs) are a perfect fit for Nostr relays:

| Nostr Relay Need | Durable Object Solution |
|------------------|------------------------|
| Persistent WebSocket connections | DO handles WebSocket lifecycle |
| Subscription state across messages | In-memory state persists in DO |
| Event storage | DO SQLite (`storage.sql`) |
| Broadcast to subscribers | DO tracks all connections |
| Global availability | DOs auto-provision near users |

### Key DO Characteristics

- **Globally unique name** - Route all relay traffic to one DO instance (or shard by pubkey/kind)
- **Colocated compute + storage** - SQLite lives with the DO, no network round-trips
- **Single-writer consistency** - No race conditions on event storage
- **Automatic lifecycle** - Starts on first request, hibernates when idle
- **WebSocket Hibernation** - Handle thousands of idle connections efficiently

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     Cloudflare Edge                          │
│                                                              │
│   Request → Worker (routing) → Durable Object               │
│                                     │                        │
│                          ┌──────────┴──────────┐             │
│                          │   NostrRelayDO      │             │
│                          │                     │             │
│                          │  ┌───────────────┐  │             │
│                          │  │ WebSocket     │  │             │
│                          │  │ Connections   │  │             │
│                          │  └───────────────┘  │             │
│                          │  ┌───────────────┐  │             │
│                          │  │ Subscription  │  │             │
│                          │  │ Manager       │  │             │
│                          │  └───────────────┘  │             │
│                          │  ┌───────────────┐  │             │
│                          │  │ storage.sql   │  │             │
│                          │  │ (SQLite)      │  │             │
│                          │  └───────────────┘  │             │
│                          └─────────────────────┘             │
└─────────────────────────────────────────────────────────────┘
```

## DO SQLite vs D1

We use DO SQLite, NOT D1:

| Aspect | DO SQLite | D1 |
|--------|-----------|-----|
| Location | Colocated with DO | Separate service |
| Latency | <1ms (local) | 5-50ms (network) |
| Consistency | Single-writer, strong | Eventually consistent |
| State coordination | Built-in (same DO) | Requires separate DO |
| Billing | Included in DO | Separate charges |
| Use case | Stateful apps | Shared databases |

## Implementation

### File Structure

```
src/relay/backends/cloudflare/
├── DoSqliteStore.ts    # EventStore using storage.sql
├── NostrRelayDO.ts     # Durable Object class
├── worker.ts           # Worker routing entrypoint
└── ../../../../alchemy.run.ts  # Alchemy stack (Worker + Durable Object)
```

### DoSqliteStore

Implements `EventStore` interface using DO's `storage.sql`:

```typescript
// Same schema as Bun SQLite - queries are portable
export const DoSqliteStoreLive = (sql: SqlStorage) =>
  Layer.scoped(EventStore, Effect.gen(function* () {
    // Initialize schema
    yield* Effect.promise(() => sql.exec(`
      CREATE TABLE IF NOT EXISTS events (
        id TEXT PRIMARY KEY,
        pubkey TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        kind INTEGER NOT NULL,
        tags TEXT NOT NULL,
        content TEXT NOT NULL,
        sig TEXT NOT NULL,
        d_tag TEXT
      )
    `))

    // Return EventStore implementation
    return {
      storeEvent: (event) => Effect.tryPromise(() =>
        sql.exec("INSERT INTO events ...", [event.id, ...])
      ),
      queryEvents: (filters) => Effect.tryPromise(() =>
        sql.exec("SELECT * FROM events WHERE ...", params)
      ),
      // ... same interface as Bun SQLite
    }
  }))
```

### NostrRelayDO

The Durable Object class:

```typescript
export class NostrRelayDO implements DurableObject {
  private connections = new Map<string, WebSocket>()
  private layers: Layer<MessageHandler | SubscriptionManager | EventStore>

  constructor(state: DurableObjectState, env: Env) {
    // Build Effect layers with DO SQLite
    this.layers = pipe(
      MessageHandlerLive,
      Layer.provide(SubscriptionManagerLive),
      Layer.provide(PolicyPipelineLive),
      Layer.provide(DoSqliteStoreLive(state.storage.sql)),
      Layer.provide(EventServiceLive),
      Layer.provide(CryptoServiceLive)
    )
  }

  async fetch(request: Request): Promise<Response> {
    // HTTP GET → NIP-11 relay info
    if (request.headers.get("Upgrade") !== "websocket") {
      return new Response(JSON.stringify(buildRelayInfo()), {
        headers: { "Content-Type": "application/nostr+json" }
      })
    }

    // WebSocket upgrade
    const pair = new WebSocketPair()
    const [client, server] = Object.values(pair)

    const connectionId = crypto.randomUUID()
    server.accept()
    this.connections.set(connectionId, server)

    server.addEventListener("message", (event) => {
      this.handleMessage(connectionId, event.data)
    })

    server.addEventListener("close", () => {
      this.connections.delete(connectionId)
      // Clean up subscriptions
    })

    return new Response(null, { status: 101, webSocket: client })
  }

  private async handleMessage(connectionId: string, raw: string) {
    const result = await Effect.runPromise(
      Effect.gen(function* () {
        const handler = yield* MessageHandler
        return yield* handler.handleMessage(connectionId, raw)
      }).pipe(Effect.provide(this.layers))
    )

    // Send responses to originating connection
    for (const msg of result.responses) {
      this.connections.get(msg.connectionId)?.send(JSON.stringify(msg.payload))
    }

    // Broadcast to matching subscriptions
    for (const msg of result.broadcasts) {
      this.connections.get(msg.connectionId)?.send(JSON.stringify(msg.payload))
    }
  }
}
```

### Worker Entrypoint

Routes all requests to a single DO instance:

```typescript
// worker.ts
export { NostrRelayDO } from "./NostrRelayDO"

export interface Env {
  NOSTR_RELAY: DurableObjectNamespace
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    // Single global relay instance
    // stubFor (Namespace.ts) is the only place an id is made: it applies DO_JURISDICTION.
    return stubFor(env, "global").fetch(request)
  }
}
```

### Alchemy Configuration

The Worker and its Durable Object are declared in `alchemy.run.ts` at the repo
root (this replaces `wrangler.toml`). `main` is `entry.ts` (the plain worker module plus the `RelayAuthority` entrypoint), so
`NostrRelayDO` stays an ordinary Durable Object class. Alchemy ships the
SQLite-backed class through Cloudflare's `exports` map, so there is no
`new_sqlite_classes` migration to maintain.

## Development and verification

```bash
just cf-dev            # alchemy dev: local workerd on 127.0.0.1:8788
BUZZ_REPO=/path/to/buzz just cf-verify
                       # typecheck, cloudflare unit tests, alchemy dev, media smoke, load smoke, Buzz e2e
```

Against the running `alchemy dev`, before the Buzz e2e, `cf-verify` runs `scripts/cf-media-smoke.ts` (upload, GET,
HEAD, 206/416 ranges, 401 without a token, 403 for a banned key, BUD-12 delete by the uploader with a one-time
token, re-upload, and an admin's hard purge, through the Worker's real authorize call to the object) and `scripts/cf-media-load.ts` (a WebSocket's REQs keep their EOSE, p95 under 250 ms, while 4 x 32 MiB uploads
run; each answers 200 or a budget 429), each on its own tenant host so the Buzz tenant is untouched.

`alchemy dev` keeps state under the local state store, so no Cloudflare account
is needed. Set `PORT` to move the port. Dev-only `DEV_PUBKEY_HEADER=true` and
`RELAY_URLS=ws://127.0.0.1:8788,...` are read from the environment.

## Deployment

```bash
RELAY_PRIVATE_KEY=<64 hex> RELAY_URLS=wss://your.relay just cf-deploy   # needs Cloudflare credentials; `just cf-plan` previews it
```

- Only the `prod` stage uses the script name `nostr-relay` (the name `wrangler.toml`
  deployed), so a prod deploy targets that Worker. Every other stage gets a name
  Alchemy derives from the stack and stage, so a test stage (`--stage test_$USER`)
  cannot touch the production Worker or its Durable Object storage. Neither path
  has been tested against a live account; before the first prod deploy, confirm
  whether a `nostr-relay` Worker exists and that its storage carries over.
- Set `RELAY_PRIVATE_KEY` to the existing key. Left unset, the Durable Object keeps
  its own generated key; a fresh one changes the relay identity.
- `alchemy deploy` refuses to run with `DEV_PUBKEY_HEADER` set.

### Local CI

```bash
BUZZ_REPO=/path/to/buzz just ci   # about 80s warm
```

Runs `pnpm run verify` (typecheck, the no-GitHub-Actions and infra gates, the
full unit suite), then `just cf-verify`. It does **not** replace
`pnpm run verify:postgres`: `ci` skips the `PostgresStore` suite (the gate
prints a banner naming it), and that suite remains the gate for storage changes
and releases. A cold `cargo build` of the Buzz test client is not in the 80s.

### Testing a deploy

Use a throwaway stage. Only `prod` pins the Worker name `nostr-relay`, so a
`test_$USER` stage gets its own derived Worker name and cannot touch the
production Worker or its Durable Object storage. Never test with `--stage prod`.

```bash
KEY=$(openssl rand -hex 32)   # keep it out of history and logs; or put it in .env
RELAY_URLS=wss://placeholder.invalid RELAY_PRIVATE_KEY=$KEY just cf-plan test_$USER
RELAY_URLS=wss://placeholder.invalid RELAY_PRIVATE_KEY=$KEY just cf-deploy test_$USER
# the deploy prints `url`; the real host is unknown until the Worker exists,
# so redeploy with it:
RELAY_URLS=wss://<printed-host> RELAY_PRIVATE_KEY=$KEY just cf-deploy test_$USER
```

Smoke tests: `curl https://<host>/info` (the `pubkey` must be the one derived
from `KEY`), `curl 'https://<host>/.well-known/nostr.json?name=nobody'` returns
`{"names":{}}`, and a NIP-42 client can AUTH, publish, and read an event back
after the Durable Object has idled. The Buzz e2e suite cannot run against a
deployment: it sends unsigned `X-Pubkey` requests and `DEV_PUBKEY_HEADER` is
never bound outside `alchemy dev`.

Tear down from the same checkout, since the stack keeps its state under
`.alchemy/`:

```bash
just cf-destroy test_$USER
```

## WebSocket Hibernation

For production with many idle connections, use WebSocket Hibernation:

```typescript
export class NostrRelayDO implements DurableObject {
  // Instead of tracking WebSockets in memory,
  // use the Hibernation API

  async webSocketMessage(ws: WebSocket, message: string) {
    // Called when hibernated WebSocket receives message
  }

  async webSocketClose(ws: WebSocket, code: number, reason: string) {
    // Called when hibernated WebSocket closes
  }
}
```

This allows the DO to "hibernate" while maintaining WebSocket connections, reducing costs for idle relays.

## Limits & Pricing

### Free Plan (SQLite DOs)

- 100,000 requests/day
- 1GB storage
- 1ms CPU time per request (after first 30ms free)

### Paid Plan

- $0.15/million requests
- $0.20/GB-month storage
- $12.50/million GB-seconds duration
- No daily request limits

See [Cloudflare Durable Objects Pricing](https://developers.cloudflare.com/durable-objects/platform/pricing/) for current rates.

## Scaling Considerations

### Single DO (Simple)

Route all traffic to one DO instance:

```typescript
const stub = stubFor(env, "global")
```

Good for: Personal relays, low-medium traffic.

### Sharded DOs (High Traffic)

Route by pubkey prefix or event kind:

```typescript
// Shard by first 2 chars of author pubkey
const shard = request.headers.get("X-Nostr-Pubkey")?.slice(0, 2) ?? "default"
const stub = stubFor(env, `relay-${shard}`)
```

Trade-off: Cross-shard subscriptions require coordination.

### Geo-Sharded DOs

Route by region for latency optimization:

```typescript
const colo = request.cf?.colo ?? "default"
const stub = stubFor(env, `relay-${colo}`)
```

Trade-off: Events stored in one region may not be visible from another without replication.

## References

- [Durable Objects Overview](https://developers.cloudflare.com/durable-objects/)
- [DO SQLite Storage API](https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/)
- [WebSocket Hibernation](https://developers.cloudflare.com/durable-objects/best-practices/websockets/#websocket-hibernation-api)
- [DO Limits](https://developers.cloudflare.com/durable-objects/platform/limits/)
- [DO Pricing](https://developers.cloudflare.com/durable-objects/platform/pricing/)

## Buzz-compatible media (R2)

The Durable Object relay serves Buzz's Blossom media surface when an R2 bucket is bound as `MEDIA`
(`alchemy.run.ts` binds one; with plain wrangler add `[[r2_buckets]] binding = "MEDIA"`). Without the
binding the relay boots normally and the media routes answer `501`.

- `PUT /upload`, `PUT /media/upload` (legacy alias: images and video only): kind:24242 `t=upload`
  auth, mandatory `X-SHA-256` that the signed `x` tag names and the body must hash to, JSON
  descriptor (`url`, `sha256`, `size`, `type`, `uploaded`, plus `dim` and `duration` when known).
- `GET|HEAD /media/<sha256>[.ext|.thumb.jpg]`: kind:24242 `t=get` auth (scoped by its `x` tags when it has any, else by its `server` tag),
  single `Range` support, `nosniff` + `CSP: default-src 'none'`, generic files as attachments.
- `DELETE /<sha256>[.ext]`, `DELETE /media/<sha256>[.ext]` (BUD-12): kind:24242 `t=delete` auth with an `x` tag
  naming the blob, `204` on success. See **Delete** below.
- Events carrying `imeta` tags are rejected (`invalid: ...`) unless they name local, stored blobs.

**Placement.** The front Worker (`worker.ts`) serves the media routes itself, with `blossom-effect`'s handler over
R2 (`media/R2Adapter.ts`), so a 32 MiB upload never runs inside the relay object. The object answers only
authorization, in exactly one internal call per media request: `POST /__internal/media/authorize` (internal marker
required; the Worker 404s the path from outside) with `{verb: "get"|"upload"|"delete", pubkey?, authTag?,
authCreatedAt?, tokenId?}`.
It applies the gate the public path did (open import → 503, tenant not bindable → 404, both sent to the client as
they are), then admission (`{ok: false, kind: "denied", status: 403, ...}`) and, for an upload, one slot of the
30-per-minute key limit (`{ok: false, kind: "rate", ...}` → 429), or, for a delete, consumption of the one-time token
(a reused one is `{ok: false, kind: "denied", status: 401, ...}`); otherwise `{ok: true, role}`. Any other answer is
a 503. Upload bytes one Worker isolate buffers at once are capped by `MEDIA_UPLOAD_BUDGET_BYTES` (default 96 MiB, each upload
charged twice its size, so one full 32 MiB upload at a time;
over it → 429). Rollback: `MEDIA_VIA_OBJECT=true` forwards media to the object, which serves it as before (it has no
delete: a `DELETE` there answers 400, and its uploads write no uploader markers); without the flag the object answers
its media routes 404.

**Delete (BUD-12).** Every upload through the Worker, a re-upload of stored bytes included, writes an uploader marker
`_uploads/<sha256>/<tenant>/<pubkey>` (an empty R2 object) before the bytes. Who may delete is policy:

- the uploader (a marker under this tenant) removes their own marker;
- otherwise the owner or an admin of the tenant takes the blob down, removing every marker of this tenant (only
  `RELAY_OWNER_PUBKEY` is the owner here: a stored `owner` row, from an invite or the dev seed, counts as an admin);
- a token with the signed tag `["purge", "true"]` (owner or admin only) is a hard purge: no `_trash/` copy, and an
  earlier trashed copy is removed too. The owner's purge removes every tenant's markers, because `RELAY_OWNER_PUBKEY`
  is deployment-wide; an admin's stays in its tenant;
- anyone else gets 403 `not allowed by server policy`; a banned or non-member key gets 403 `relay membership required`.

The bytes are shared by every tenant, so they are removed only when no marker remains under any tenant. Otherwise a
delete moves them to `_trash/<sha256>.<ext>` (with their metadata plus `trashed`); **expiring `_trash/` needs an R2
lifecycle rule on the bucket (for example 30 days), which is the owner's configuration and is not set by this repo.**
Blobs uploaded before markers existed, or through the rollback path, have none: only a takedown removes them.
Tokens are one-time: the object keeps each used delete token's id in `media_delete_tokens` until `created_at + 3600`
plus a 120 s margin (`DELETE_TOKEN_MARGIN_SECS`), since the Worker checks the proof window against its own clock.
There is no lock: an upload racing a delete always wins (the upload writes its marker first, re-checks its bytes,
then re-checks its marker and writes it, and the bytes, again if a takedown removed them; every delete, a purge
included, holds the bytes in memory, re-lists the markers after removing them and puts them back if one appeared),
and an upload never answers 409.

What delete does not do: it does not remove events that reference the blob (they show broken media; use NIP-09 or a
9005 for that); it does not reach browser caches, which may keep a blob for a year (`Cache-Control: private,
max-age=31536000, immutable`); reads are not checked against markers, so a blob another tenant still holds stays
readable by hash on every tenant; neither the markers nor the bytes are in the nightly backup.

**Metadata (stage 4).** By default every image and video carrying metadata is refused, `422 metadata forbidden`
(Buzz's rule). `MEDIA_METADATA` lets a host keep it: `strip` (default), `keep` (everything but location) or
`keep-gps`; one value for every host, or `relay.b4uni.com=keep,*=strip` per tenant key (an entry that does not parse is
ignored; a host no entry names gets `strip`). An upload asks for a mode with the signed tag `["metadata", "keep"]` or
`["metadata", "keep-gps"]` in its kind 24242 token. The mode used is the one asked for when the host allows that much,
else `strip`; a repeated or unknown `metadata` tag is `400 invalid metadata tag`. Under `keep` the relay looks for
location itself and refuses `422 location metadata forbidden`: the EXIF GPS IFD, XMP location properties (every packet,
extended XMP reassembled), IPTC and Photoshop place names, MP4 `©xyz`, `loci`, Apple `com.apple.quicktime.location.*`
items, any `keys` name about location (ffmpeg's bare `location`), any text value shaped like an ISO 6709 coordinate,
unknown `uuid` boxes and timed-metadata tracks (Apple `mebx`, GPMF, `camm`: they can be a GPS log); metadata it cannot
parse or verify (malformed EXIF, compressed PNG XMP, unknown MP4 `udta`/`meta` children or boxes) is refused too. In
every mode bytes after an image's end marker (Google Motion Photos) are refused. Under `keep` and `keep-gps` the video
path takes what phones record (stage 4d): QuickTime `.mov` (stored and served as `video/mp4`, the same box format), any
codec (HEVC, ProRes, ...), more than one video or audio track, and `moov` after `mdat`; `keep-gps` also takes any box
and any track. `strip` keeps Buzz's H.264/AAC fast-start rules. Reads are member-gated per community, not per file, so
a photo kept with GPS is readable by every member. The rollback path (`MEDIA_VIA_OBJECT=true`) always strips. `imeta` may carry `ox`
(NIP-94, the original's sha256), a fork addition. `blossom-effect/sanitize` makes a file pass for a mode before upload. `blossom-effect/inspect` lists what metadata a file carries (camera, dates, software, author, colour profile, thumbnails, location, timed metadata tracks) for an upload screen, and `sanitize` returns a `report` of what it removed and kept.

Limits versus Buzz: uploads are buffered, so the cap is `MEDIA_MAX_BYTES` (default 32 MiB) rather than
Buzz's 50/100/500 MiB per type; no blurhash and no resized thumbnail (`.thumb.jpg` serves the stored
original, and the descriptor omits `thumb`); uploader markers keep the key and time but no event id (Buzz's
upload records keep one);
Permissive (pre-NIP-FI) auth rules only.

## Relay allowlist (members only)

Off by default. Set `REQUIRE_RELAY_MEMBERSHIP=true` and `RELAY_OWNER_PUBKEY=<64 hex>` to make a host members-only
(without a valid owner key the Durable Object refuses to start). The owner is always a member. Each host keeps its
own roster in the `relay_members` table.

- **Managing members:** the owner or an admin signs kind 9030 (add, optional `["role", "member"|"admin"]`) or 9031
  (remove). Admins add and remove plain members only; only the owner grants admin; the owner cannot be removed.
- **Checked:** at NIP-42 AUTH (`restricted: not a relay member`), on `/events`, `/query` and `/count`
  (403 `relay_membership_required`), on the Blossom routes (403 `relay membership required`), and again after a
  hibernation wake. Removing a member closes their open sockets.
- **Not checked:** NIP-11 `/info` and `/api/invites/claim`.
- With the switch off, kinds 9030 and 9031 are ordinary events and nothing changes. This is not NIP-43: the relay
  does not advertise 43 and publishes no relay-signed member list.

## Community bans and NIP-OA

The ban gate is always on and independent of the allowlist: with no bans stored it changes nothing. It follows Buzz's
community moderation (`moderation_commands.rs`, `moderation_authz.rs`).

**Ban and unban.** Sign a kind 9040 (ban) or 9041 (unban) event with a `p` tag naming the target (64 hex) and send it
as a normal `EVENT` over WebSocket or `POST /events`. A ban takes an optional `["expiration", "<unix seconds>"]`
(absent means permanent) and an optional `["reason", "..."]`.

- **Who may:** the owner (`RELAY_OWNER_PUBKEY`) or an admin from `relay_members`. An admin cannot ban the owner or a
  fellow admin; only the owner can ban an admin. With no owner configured and no admins, nobody may ban. Unban is open
  to any owner or admin. A banned key cannot issue commands, not even an unban. A command whose `created_at` is more
  than 120 s from now is refused, so a captured one cannot be replayed later.
- **State:** `community_bans` (the row stays after an unban, `banned = 0`) and `moderation_actions` (audit trail) in the
  host's own Durable Object SQLite. Other code reads it through `NostrRelayDO.admission(pubkey, attestation?)`.
- **Privacy:** Buzz never stores 9040/9041. Here they are stored but readable only by the key that signed them, so a
  `reason` is not visible to members.
- **Refused as a ban:** NIP-42 AUTH (`OK false`, `blocked: you are banned from this community`); every EVENT, REQ and
  COUNT on an open socket (same text in `OK`/`CLOSED`); `POST /events`, `/query`, `/count` (403,
  `{"error": "blocked: you are banned from this community"}`); the Blossom routes (403 `relay membership required`,
  the same refusal a non-member gets, as in Buzz). A ban closes the target's open sockets at once and a hibernation
  wake closes them too. With the allowlist on, a non-member is refused as a non-member before the ban is looked at,
  as in Buzz.
- **Not implemented:** timeouts (9042/9043), report resolution (9044), the notice DM and `/members/{pk}/ban` REST.
  Not checked: NIP-11 `/info` and `/api/invites/claim`.

**NIP-OA (owner attestation).** An agent key can present `["auth", <owner>, <conditions>, <sig>]`, the owner's
BIP-340 signature over `SHA256("nostr:agent-auth:<agent>:<conditions>")`. It is read from the NIP-42 AUTH event's own
tag (exactly one), or on HTTP from one `X-Auth-Tag` header holding the tag as a JSON array, else from the NIP-98
event's single `auth` tag, and judged at the `created_at` of that signed event. `created_at<` and `created_at>`
clauses are strict; `kind=` clauses are syntax-checked only (they limit what the agent publishes later). Lowercase
hex only, owner must differ from agent, bad conditions or two tags mean no credential. The code is
`verifyAuthTagForAuthEvent` and `attestedOwner` in `DoOwnerAttestation.ts`; the NIP-OA vector from the spec is a test.

- **Ban cascade (always on):** an agent is banned when its own key, the owner it attests on this request, or the owner
  it attested on an earlier AUTH (`agent_owners`, first one wins) is banned. Lifting the owner's ban frees the agent.
- **Membership through the owner (off by default):** `ALLOW_NIP_OA_AUTH=true` lets a non-member agent in when the owner
  it presents is a relay member, as Buzz's `BUZZ_ALLOW_NIP_OA_AUTH` does; production Buzz leaves it off. The agent is
  never added to `relay_members`. Removing the owner closes the agent's sockets, and a wake keeps a virtual member only
  while the owner it attested is still a member and the flag is on.

**Bans and invites.** A banned key (or one whose attested owner is banned) can neither mint (`POST /api/invites`) nor claim (`POST /api/invites/claim`) an invite: both answer 403 `blocked: you are banned from this community`. Claims otherwise work for non-members, so the ban check there is by key and stored or presented owner, not by membership.

**Calling the gate from the git gateway.** `entry.ts` (the Worker module Alchemy bundles) exports a named
`RelayAuthority` WorkerEntrypoint with `admission({ tenant, pubkey, authTag?, authCreatedAt? })`. Bind it from the
gateway Worker as a service binding with `entrypoint: "RelayAuthority"`; it has no HTTP route. `tenant` is the request
host (normalised like the Worker does; with `ALLOWED_HOSTS` set, other hosts are refused), `authTag` the NIP-OA tag
(array, or its JSON text) from the NIP-98 event and `authCreatedAt` that event's `created_at` (without it a tag is no
credential). It resolves `{ok: true, via: "open"|"member"|"owner", owner?}` or
`{ok: false, reason: "relay_membership_required"|"banned", message}`, and **rejects** on a bad argument, an unknown
tenant or a failing Durable Object: a gateway must answer 503 then, never treat it as a refusal. The Durable Object is
a plain class, so the entrypoint reaches it with an internal `fetch` to `/__internal/admission`; the public Worker
answers 404 on `/__internal/*` and deletes the `x-relay-internal` marker from every request it forwards (also in
`mount.ts`). The call does not bind a tenant or add a NIP-42 authority. 

**`repoAccess`.** The same entrypoint has `repoAccess({ tenant, owner, repo, pubkey, authTag?, authCreatedAt? })`
(`authCreatedAt` is an addition to the git-gateway design table: the tag is judged at the NIP-98 event's time). It ports
Buzz `authorize_git_read`: admission first (relay membership, then ban, same as above), then the live kind 30617 for
`(owner, d=repo)`, its **first** `buzz-channel` tag (must be a UUID; a bad first tag is broken even if a later one is
valid; none is unbound), the caller's role in that NIP-29 channel, the archived flag and the parsed `buzz-protect` tags.
It resolves `{ channelId, role, archived, protect, protectMalformed }` or `null`. `null` is one generic denial for a
missing, deleted, unbound or broken announcement, a non-member, an unknown role, a banned key, a banned attested owner
and a non-member of the relay; there is no owner bypass (the announcement author must hold a channel role). Bad
arguments, an unknown tenant and a failing Durable Object **reject**, so the gateway answers 503, not 404. Archived
channels still read; `archived` tells the gateway to refuse pushes. `protect` rules are
`{ pattern, pushRole?, noForcePush, noDelete, requirePatch }` (`push:owner|admin|member`, strictest wins; unknown rules
skipped; patterns must start with `refs/` and are kept raw, so `refs/**` glob matching is the gateway's job). Buzz
denies a push on a malformed or over-50 `buzz-protect` set; here the read still succeeds and `protectMalformed: true`
says the gateway must treat the repo as read-only. Not built here: the `git_repos` binding row (`repoCreated`),
`publishRefState`, `appendRefLog`, `listBoundRepos`. The internal route is `/__internal/repo-access`, hidden like
`/__internal/admission`.

**Differences from Buzz:** nobody can ban the relay owner (the owner is configuration here, so a stored ban would block
its own unban); 9040/9041 are stored (author-only) instead of executed and dropped; a past `expiration` is accepted and
the ban is simply over, as in Buzz, but the live sockets are still closed; the NIP-98 event's own `auth` tag is also
accepted on HTTP, not only the header; moderator authority is only the owner and `relay_members` admins, with the
roster managed through 9030/9031 only while the allowlist is on.


## Jurisdiction, import door, backup and git forwarding

**`DO_JURISDICTION`** (`us`, `none`, or unset). A Durable Object's jurisdiction is part of its id and cannot
change, so it must be set before the first byte of a tenant is written. `Namespace.ts` (`tenantNamespace`,
`stubFor`) is the only place that makes an id; any other value throws. `Namespace.test.ts` fails the build if
anything else calls `idFromName`. Switching a deployed Worker that already has tenant data from unset to `us`
names new, empty objects and orphans the old ones.

**Import door** (`/__import/*`, `DoImport.ts` in the Worker, `DoImportDoor.ts` in the object). Answers only while
`RELAY_IMPORT_TOKEN` (at least 32 characters) is bound; otherwise 404. Bearer in constant time, tenant from
`?tenant=` (must be in `ALLOWED_HOSTS`). The Worker forwards the bearer with the internal marker (`import`), and
the object checks both against its own `RELAY_IMPORT_TOKEN`: a request that carries only the marker is a 404 there.
While the token is bound and the phase is `open`, the object serves **nothing** but static NIP-11 and CORS
preflights (every other route and every WebSocket message answers 503 / closes with 1013): the loaded rows are not
yet a settled whole, and the in-memory NIP-29 state does not know them. `reset` and `close` rebuild group state from
the stored events and drop the Effect runtime, connections and subscriptions, so after `close` private channels
are enforced from the imported rows. Bind the token for the migration, and unbind it after cutover. While the import is open the replay builds group state in memory and writes **no** events, so `close` compares the rows exactly as loaded (a Buzz export lacks the roles projection `39003`, DM channels' projections and others the engine would write, and any projection it would re-sign changes the digest). After a matching `close` the object writes those projections; `status` then shows more events than the export, and `closedWith` keeps the numbers the close compared. `status` also returns `byKind` and `perChannel` (members per channel), the shapes of the manifest's `byKind` and `channelState.perChannel`, and a refused `close` returns them too, to show where counts differ. If writing the projections after a matching `close` fails, `close` answers HTTP 500 `{ok:false, error:"projections failed", projectionError, phase:"closed", ...}`: the import stays closed and matched, and a restart of the object (a deploy) writes them. A group with a stored relay-signed 39000 but no creation event (a Buzz channel that exists only as its projections) is seeded from the newest 39000, 39001 and 39002 of the relay key (valid id and signature, pubkey = relay key), never from a synthesized 9007: private unless `public`, closed unless `open`, members from 39002 (none without one), roles from 39001, then later 9000/9001/9002 events replay on top and earlier ones are covered by the projections. A projection that fails to verify or parse leaves the group unseeded (readable by the relay only) and counts in `replaySkipped`; `status` reports `replaySeeded`. A `close` that the replay skipped events for answers 409 `replay skipped` unless the body has `acceptReplaySkips: true`. `canRead` now
denies a message of a group the engine does not know to everyone but the relay's own key (the engine refuses such
events on the protocol, so they can only come from the door). Routes: `GET status`; `POST reset | events | members | bans |
backfill-git | close | reopen`. The phase (`open` or `closed`) is in `tenant_meta.import_phase`; every write but
`reopen` answers 409 once closed, and `reopen` works only when `RELAY_IMPORT_REOPEN` is the tenant. Rows are
loaded as they are (id and signature checked, no policy, no replacement, `d_tag` filled). The digest in `status` is
the sha256 of the sorted event ids joined by `\n`, as buzz-school's `relay-move/manifest.ts`.

**Backup** (`DoBackup.ts`). With an R2 `BACKUP` binding each tenant object sets a daily alarm at 08:00 UTC and
writes `relay-do/<tenant>/<YYYY-MM-DD>/events-NNNN.ndjson.gz`, `members.json`, `bans.json` and, last,
`manifest.json` (buzz-school manifest v1, including `channelState` and `duplicateReplaceables`; `channelState.attributes`
is a digest of the DO's projection tags and is not comparable with the one buzz-school computes from Postgres).
Chunk files are gzip; in the manifest a chunk's `bytes` and `sha256` are of the **uncompressed** ndjson. Restore is the
import door: `gunzip` each chunk and post the ndjson to `events`, then `members`, `bans`, `backfill-git`, and `close`
with the manifest's numbers. A reset during a slice is detected with a run generation number checked after every
R2 write; a run deletes the date's earlier `manifest.json` before it starts. The status field `gitBindings` is the row
count of `git_repo_names`, which buzz-school compares with the manifest's `notExported.git_repo_names`; `gitRepos`
(rows of `git_repos`) is additive.

**Git forwarding.** `/git/*` of a tenant host goes to the optional `GIT` service binding with its URL and Host
kept; the internal and unmapped markers are stripped. Only for hosts named in `ALLOWED_HOSTS` (unset: not
forwarded). Unbound: 503 `git unavailable`.
