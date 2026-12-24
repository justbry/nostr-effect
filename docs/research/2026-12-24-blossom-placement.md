# Where should the relay's Blossom media live?

Date: 2026-12-24. Status: research brief; nothing built or deployed. Production was touched only by unauthenticated public requests to `relay.b4uni.com` (results below). No upload, no write, no deploy, no secret.

Scope: the Buzz-compatible Blossom surface of the Durable Object relay, `src/relay/backends/cloudflare/DoMedia.ts` and `DoMediaValidation.ts`, as pinned in production (`ae04727`, the same as fork `main` `472c575` for `src/relay/backends/cloudflare/`). It answers buzz-school PR #2012 (`docs/research/2026-12-24-blossom-picture-store.md`), which listed five limits: gated reads, no delete, metadata refused instead of stripped, blobs without `customMetadata` answering 404, and every media request running in the relay's one Durable Object.

Upstream references: `~/repos/buzz` at `5dc693aea`; Blossom BUD-01, 02, 05, 11 and 12 (all `draft`, `github.com/hzrd149/blossom/buds/`).

**Revised 2026-12-24** after an independent review by a second model (Fable), which read this brief, the package spec (`docs/2026-12-24-blossom-effect-package.md`), the relay code, the Buzz checkout and blossomflare (`github.com/iqbqioza/blossomflare`, a small Cloudflare Blossom server used as prior art for delete). Its corrections are folded in below and marked **(review)**. The review's claims about Buzz and this repository were checked against the code. Its claims about platform limits (isolate memory, CPU budgets, what the R2 binding supports) are from memory and still need checking against Cloudflare's documentation.

## Answer in short

- **Placement: move media out of the Durable Object into the relay's own front Worker, in the same script and the same repository.** Media requests are stateless apart from one question, "may this key use the relay?", and that question already has an internal door (`ADMISSION_PATH`). The bucket is already bound to the same script. This takes media's CPU and memory off the single writer that serves every socket, and leaves the Buzz contract, the host, the paths and the deploy unchanged. A separate Worker or repository adds a deploy and a service binding but buys nothing more. An off-the-shelf Blossom server would break the Buzz contract.
- **Metadata: keep stripping in the client and keep refusing it in the relay on `PUT /upload`.** That is Buzz's deliberate design (#2006). Stripping on `/upload` would store bytes whose hash is not the one the client signed. If server-side stripping is wanted, add it as a separate BUD-05 `PUT /media` route that is clearly a transforming endpoint. Put the stripper (JPEG, PNG and WebP, including orientation detection) in one shared TypeScript module in nostr-effect that buzz-school also uses.
- **Public reads: defer them.** If a consumer needs them, prefer a separate public bucket on a custom domain (review); per-tenant markers set only by the relay owner or admins, served from the front Worker with a short cache lifetime, are the alternative. Not presigned URLs. **Delete: add BUD-12 `DELETE /<sha256>` now**, for the relay owner or admins (takedown) and for the uploader. It needs an uploader record, which the relay does not write today.
- **Effort:** move to the front Worker, about 3 to 4 days. Delete, about 2 days. Shared stripper with WebP, about 1.5 days. Public tier, about 1.5 days if wanted. Spend stays at about $0. Every deploy, the delete policy and any public tier are the owner's.
- **(review) Do two things first, before any of the above.**
  1. **Repair the 226 blobs without metadata now.** They are every blob the bucket holds, so every stored blob answers 404 today. That is the largest visible defect, and it does not depend on placement. A one-off rewrite run by the owner takes about an hour (section 3).
  2. **Fix a tenant-scoped key scheme before the delete work writes its first key.** Keys written without a tenant cannot be taken back cheaply.
- **(review) Keep the upload limiter exact** by taking the slot in the object, in the admission call the upload already makes. This replaces the earlier choice of a Workers Rate Limiting binding. Guard the Worker's memory with a budget of in-flight bytes.

## What the code does today

**Routing.** The Worker does no media work. It strips internal markers, handles the import door and git, and forwards everything else to the tenant's object (`worker.ts:35-67`). The object answers media after its import gate and tenant bind (`NostrRelayDO.ts:1112-1117`), inside its `fetch` (`NostrRelayDO.ts:1155-1163`). Routes are only `PUT /upload`, `PUT /media/upload`, and `GET|HEAD /media/*` (`DoMedia.ts:479-481`). CORS does not list `DELETE` (`NostrRelayDO.ts:2056`).

**Live behaviour, 2026-12-24 (unauthenticated):**

| Request | Status |
|---|---|
| `GET /media/<64 zeros>.png` | 401 |
| `HEAD /media/<64 zeros>.png` | 401 |
| `DELETE /media/<64 zeros>.png` | 400 (no route) |
| `DELETE /<64 zeros>` | 400 (no route) |
| `OPTIONS /media/<64 zeros>.png` | 204, `allow-methods: GET, HEAD, POST, PUT, OPTIONS` |

**What runs inside the object for each media request:**

- Auth decode and Schnorr verify (`DoMedia.ts:185-245`).
- Admission, a synchronous in-memory call (`DoMedia.ts:153-163`, `NostrRelayDO.ts:619-631`).
- For uploads: the body buffered up to `MEDIA_MAX_BYTES` (default 32 MiB, `DoMediaValidation.ts:179`; `DoMedia.ts:268-290`), a SHA-256 of the whole body (`DoMedia.ts:259-262,363`), and a byte-walking validator over the whole body (`DoMedia.ts:298-314`), then the R2 put (`DoMedia.ts:379`).
- For reads: one R2 `list`, one `head`, and one ranged or full `get`, streamed (`DoMedia.ts:437-471`).

**Storage layout.** One object per blob, `<sha256>.<ext>`, at the bucket root. The sidecar is the object's `customMetadata`: `mime`, `ext`, `size`, `uploaded`, `dim` and `duration` (`DoMedia.ts:8-11,372-379`). There is no uploader, no tenant and no public flag. A blob without `mime` answers 404 (`DoMedia.ts:440-442`).

Buzz differs here. Blob bytes are a shared content-addressed store, but the sidecar is per community, `_meta/{community}/{sha}.json`, and "the metadata sidecar is the tenant read gate" (`buzz-media/src/storage.rs:440-452`). Buzz also writes an optional per-upload record, `_uploads/{community}/{sha256}/{event_id}.json`, holding who uploaded and when (`buzz-media/src/upload_record.rs:1-20`). The nostr-effect key has no tenant, so on a multi-tenant deploy a member of host A could read a blob uploaded on host B if they know its hash. Production has one tenant (`ALLOWED_HOSTS=relay.b4uni.com`, buzz-school `stacks/relay-do/README.md:63`), so this is latent, but it matters for any delete design.

**Other users of the bucket in the object.**

- The imeta policy runs `list` and `head` for every imeta tag of every published event (`DoMedia.ts:675-729,747-764`). It is registered only when `MEDIA` is bound (`NostrRelayDO.ts:393-398`).
- The upload limiter counts in the object's memory, exact because there is one instance (`DoMedia.ts:89-134`, `NostrRelayDO.ts:226`).

**Backups.** The nightly backup does not cover media: `DoBackup.ts` writes only to the `BACKUP` bucket and never reads `MEDIA`. A delete is therefore permanent. **(review)** It exports only events, members and bans (`DoBackup.ts:5-10`), so the uploader records that section 3 adds would not be backed up either, wherever they live.

**(review) Browser caching.** Reads are served `private, max-age=31536000, immutable` (`DoMedia.ts:421`), Buzz's own header. A browser that has fetched a blob keeps it for a year, so no delete or takedown reaches it. The delete documentation must say so.

## 1. Placement

### Coupling cost of staying in the Durable Object

- **One thread for everything.** The object is the one writer for every publish, REQ, AUTH and admission question of the tenant. A 32 MiB upload is hashed and walked byte by byte by the JPEG, PNG, WebP, GIF or MP4 validator (`DoMediaValidation.ts:305-460` and the MP4 walker) on that same thread. While it runs, no socket message is processed. Reads are cheaper, but each still holds the object for three R2 round trips.
- **Memory.** The isolate's memory is shared by the object's state and every buffered upload. The limiter allows 2 uploads in flight per key (`DoMedia.ts:76`), with no global cap. **(review)** `readBounded` holds the list of chunks and the joined copy at the same time (`DoMedia.ts:268-290`), so one 32 MiB upload peaks near 64 MiB. Ten members uploading 32 MiB videos at once is therefore more than 640 MiB in one isolate. If the isolate exceeds its memory limit, Cloudflare resets the object, and **every WebSocket of the community drops**, not only the uploads. This is the strongest argument for moving.
- **Hibernation and duration.** Any HTTP request wakes a hibernated object. That runs the constructor and `restoreConnections` under `blockConcurrencyWhile` (`NostrRelayDO.ts:353`) and bills duration while the request runs. A slow client trickling a 32 MiB body keeps the object awake for the whole upload.
- **The import gate.** While an import is open, media answers 503 like everything else (`NostrRelayDO.ts:1112-1114`). That is correct for gated routes. A public tier would not need it.

### Options

| | A. Stay in the DO | **B. Front Worker, same script (recommended)** | C. Separate Worker or repository | D. Off the shelf |
|---|---|---|---|---|
| What moves | nothing | `isMediaRoute` handled in `worker.ts` before `stubFor`; the object answers only admission | new script (e.g. `b4u-media`), routed on `relay.b4uni.com/media/*` and `/upload`, bound to `RelayAuthority` | `blossom-server`, `route96`, or a hosted Blossom service |
| Buzz contract (`buzz-relay/src/api/media.rs:3-7`) | kept | kept: same host, paths, auth and errors | kept, but the route split on one host has to be maintained | **broken**: no `/media/<sha>.<ext>` paths, no `t=get` member gate, no `/media/upload` alias, no imeta verification against the bucket |
| Membership | in-process | internal `POST ADMISSION_PATH` to the tenant stub (`NostrRelayDO.ts:1071-1080,1301-1320`), as `requestAdmission` does (`RelayAuthority.ts:92-113`) | RPC `RelayAuthority.admission` over a service binding (`entry.ts:39-41`), the git gateway's pattern (`worker.ts:53-55`) | none: a proxy in front would be needed anyway |
| imeta verify | unchanged | unchanged: the object keeps its `MEDIA` binding, read-only use | unchanged: the relay script still binds the bucket | lost |
| Upload limiter | exact, in memory | **(review)** still exact: the slot is taken in the object, in the admission call (see below) | same as B | its own |
| Data residency (`us`) | kept | kept | kept | lost if hosted |
| New infra | none | none: the Worker already has `env.MEDIA` (one env for the script, `alchemy.run.ts:61-63`; buzz-school `stack.ts:37`) | a Worker, a stack, a route, a binding | a host |
| Effort | 0 | **3 to 4 days** | 5 to 8 days | proxy plus migration, and still incompatible |

**Why B over C.** The media code is pure functions over a `MediaBucket` and a `MediaContext` (`DoMedia.ts:41-157`). B moves the call site, not the code. C would duplicate the validation, imeta rules, contract tests and `scripts/verify-cf.sh` coverage across two deploys, and every Buzz contract change would need two coordinated releases.

**Owner decision, 2026-12-24.** The code moves into a workspace package, `blossom-effect`, on Effect v4. The deploy and placement B are unchanged: the relay Worker imports the package. The layout and test plan are in `docs/2026-12-24-blossom-effect-package.md`.

The review prefers no separate package: a `src/blossom/` directory with an import-boundary test, on the single release process. It accepts the decision and flags one hazard: the package dependency must not break nostr-effect's npm release (spec, Packaging).

**Changes B needs:**

1. `MediaContext.isMember` becomes async (`DoMedia.ts:153-156`). The front Worker implements it with a call to the tenant's `ADMISSION_PATH` carrying `INTERNAL_HEADER` (the same body as `requestAdmission`: `pubkey`, `authTag`, `authCreatedAt`). An error or a 503 during an import must fail closed as 503, never be read as a refusal (`RelayAuthority.ts:10-13`).
2. In `worker.ts`, after the internal-path and import checks and the `ALLOWED_HOSTS` check, route `isMediaRoute` to `handleMediaRequest` with `env.MEDIA`. A media request on a host outside `ALLOWED_HOSTS` must still answer 404 before any R2 call.
3. **CORS (review).** `isMediaRoute` does not match `OPTIONS` (`DoMedia.ts:479-481`), so preflights would still be answered by the object (`NostrRelayDO.ts:1121-1126`) while responses come from the Worker. Answer media preflights in the Worker too, and share one header constant with the object (`NostrRelayDO.ts:2052-2056`).
4. **Rollback (review).** Keep the object's media branch (`NostrRelayDO.ts:1155-1163`) behind an env flag for one deploy, and remove it in the next. Keep the bucket for `createMediaImetaModule`.
5. **Limiter (review; replaces the earlier recommendation).** Take the upload slot in the object, through the admission call the upload already makes, for example `/__internal/media/authorize-upload`, which answers admission and the slot together.
   - The 30-per-minute count stays exact, with no extra round trip and no new binding.
   - The exact `Retry-After` the 429 sends today is kept (`DoMedia.ts:105-109,516-518`).
   - The count is per tenant by construction, as Buzz's is (`buzz-relay/src/api/media.rs:1850`, the test `upload_rate_limiter_is_scoped_by_community`).
   - Buzz's order (membership, then rate limit, then body read) is kept (`media.rs:3678-3686`).

   The Workers Rate Limiting binding is the fallback. It is approximate, counts per location, and answers only yes or no.
6. **Memory guard (review).** Drop the "2 in flight per key" cap: releasing it would need a second call to the object. But it was the only memory guard, so replace it with a per-isolate budget of in-flight bytes in the Worker, counted from `Content-Length` and enforced while reading. When the budget is full, answer 429 with a short `Retry-After`.
7. **Admission caching.** No cache at first. A positive answer cached for N seconds means a ban takes up to N seconds to reach media. If the hop ever matters, cache positive answers only, never a 503, for at most 30 s, on the owner's word.
8. **Cheaper reads (review).** When the URL carries an extension, one `get("<sha>.<ext>")` returns the bytes and the metadata together. That replaces today's `list`, `head` and `get` (`DoMedia.ts:437-471`). Keep `list` only for extensionless URLs.
9. **CPU (review).** Hashing and validating 32 MiB in a Worker needs the Workers Paid plan's CPU budget. Confirm the account's plan, and the per-request CPU limit configured, before the move.
10. Tests: move the media cases of `DoMedia.test.ts` to the Worker path, keep the imeta tests in the object, then run `scripts/verify-cf.sh`. It must also run the Buzz media e2e suites with membership enforced (spec, Testing, layer 6).

What it buys:

- Uploads, hashing and validation run in Worker isolates, not in the object. **(review)** A Worker isolate is shared by concurrent requests, so two large uploads in one isolate can still fail together. But the community's sockets survive, and that is the real gain.
- A gated read costs one small admission hop to the object, instead of the whole request running there.
- A public read (section 3) never touches the object.

## 2. Metadata stripping: server or client

**Buzz refuses on purpose.** The upstream commit is titled "Strip media metadata on clients and reject it at the relay" (`5cfd69cb0`, Buzz #2006). The relay's validator rejects with `MetadataForbidden`, 422 (`buzz-media/src/error.rs:43,242`; for example `validation.rs:346,404`). The Buzz desktop client strips before hashing:

- Still JPEG, PNG and WebP are decoded and re-encoded with the EXIF orientation applied (`desktop/src-tauri/src/commands/media.rs:200-283`, `apply_orientation` at `:275`).
- GIF is stripped structurally (`:205-210`).
- Animated PNG and WebP are stripped structurally, and refused when stripping would change their look: EXIF orientation or an ICC profile (`:214-247`, `media_animated.rs:154-160,207-260,363-415`).

nostr-effect ports the refusal faithfully: JPEG (`DoMediaValidation.ts:305-351`), PNG (`:364-392`), WebP (`:394-435`).

**Stripping on `PUT /upload` breaks the hash contract.**

- BUD-11 makes `X-SHA-256` the implied hash of `PUT /upload`, and the signed `x` must name it. nostr-effect enforces that the body hashes to it (`DoMedia.ts:352-364`).
- If the server stripped after that check, the stored blob would be `sha256(stripped)`. The descriptor's `sha256` and `url` would name the new hash, while the client's `x` and local hash name the old one.
- Any client that writes its own hash into `imeta x` would then publish an event that the imeta policy rejects with "imeta references nonexistent blob" (`DoMedia.ts:696-697`), because no blob has that hash.
- `HEAD /media/<original>` would answer 404 after a successful upload.
- Buzz's own clients would see a descriptor hash that differs from what they signed. Upstream refuses rather than strips, so they have no reason to handle that.

This is a fork-only behaviour Buzz would not take for `/upload`.

**The standard place for a transforming upload is BUD-05 `PUT /media`.** There "the server SHOULD perform any optimizations or conversions it deems necessary", with auth `t=media` and an `x` naming the original's hash. The descriptor returned describes the stored, transformed blob. (BUD-05 does not say this outright; BUD-02 defines the descriptor `sha256` as the blob's hash.) Buzz has no `PUT /media` route (`buzz-relay/src/router.rs:286-293`). It would be additive: Buzz clients never call it, and `/upload` keeps its exact-byte semantics. Whether upstream would take it is unknown; nothing in the Buzz repository speaks to it. **Flagged.**

Note the clash with the Buzz legacy alias `PUT /media/upload` (`DoMedia.ts:480`). It is a different path, so there is no conflict, but the docs must keep the two apart.

Answers to the owner's follow-up are in section 5.

## 3. Public reads and delete, in the front Worker

### Public read tier: defer, and if built, mark per blob

- BUD-01 and BUD-11 allow either: "Authorization tokens are optional; servers MAY require them", and BUD-01 lists 401 for missing auth. Buzz requires a token (`buzz-relay/src/api/media.rs:1765`, the test `media_reads_reject_unauthenticated_get_and_head_before_sidecar_gate`). A public tier is a fork-only policy change. It is the owner's call.
- The one known consumer, buzz-school's catalog pictures, was recommended a separate R2 bucket (buzz-school PR #2012). Nothing else needs public media today. **Recommendation: do not build it now.**
- **(review) If built, prefer a separate public bucket on a custom domain** behind the Cloudflare cache. A custom domain exposes every key in its bucket, so the bucket must hold only public blobs. The marker design below is the alternative. Its weakness is takedown: the Cache API purges per data centre, and a public year-long `max-age` keeps the blob in every browser and shared cache that saw it. A marker tier would need a short `max-age`.
- **(review) Presigned R2 URLs are not the answer, for reads or uploads.**
  - Uploads: the relay must hash and validate the bytes before storing them (`DoMedia.ts:352-366`), and Buzz clients expect one `PUT /upload`.
  - Reads:
    - a presigned URL is a bearer link that outlives a ban for its lifetime;
    - it needs S3-API keys in the Worker, a new secret;
    - blobs are stored without R2 `httpMetadata` (`DoMedia.ts:379`), so R2 would serve them without the content type, CSP, `nosniff` and disposition the Worker sets (`DoMedia.ts:417-425`);
    - with a 32 MiB cap there is nothing to gain, because streaming from R2 through the Worker costs little CPU and egress is free.
- **If built as markers, mark per blob, not by prefix.** Buzz clients build `/media/<sha>.<ext>` URLs, so a `/media/public/...` prefix would give one blob two URLs, and imeta's `isLocalMediaUrl` (`DoMedia.ts:546-559`) would need a second form.
  - **Mark:** an empty object `_public/<tenant>/<sha256>`. R2 bindings cannot update `customMetadata` in place, so a marker avoids rewriting the blob. `parseMediaPath` (`DoMedia.ts:388-396`) and the `<sha>.` list prefix never reach `_`-prefixed keys.
  - **Serve:** a `GET|HEAD /media/<sha>[.ext]` with no `Authorization` header checks `_public/<tenant>/<sha>`. If the marker is present, the blob is served with a public, short `Cache-Control` (for example an hour) through the Cache API, so a takedown takes effect within that time. The object is never woken. Otherwise the answer is 401 as today. Requests that carry a token keep the gated path unchanged.
  - **Who marks:** the relay owner or admins only. A member must not be able to publish a community's media to the world. Marking would be an admin-signed request (a NIP-98 `POST /media/<sha>/public`, or a `t=public` 24242 token, which Blossom does not define). The role check is one more internal call to the object (`membership.roleOf`, as `banContext` uses it, `NostrRelayDO.ts:641-647`).
  - **Effort:** about 1.5 days. **Owner:** the policy (who may mark, and whether the tier exists at all).

### Delete: BUD-12 `DELETE /<sha256>`

- **Spec.** BUD-11 and BUD-12: kind 24242, `t=delete`, and an `x` equal to the URL's hash is required. Multiple `x` tags must not delete several blobs. Answers: 200 or 204, 401 or 403 ("not allowed by server policy"), 404, 429, 503. Who may delete is server policy.
- **Also accept** `DELETE /media/<sha256>[.ext]`, so Buzz-style URLs work. Add `DELETE` to CORS (`NostrRelayDO.ts:2056`).
- **The gap.** The relay records no uploader. `customMetadata` has no pubkey (`DoMedia.ts:372-378`), and a re-upload of the same bytes returns the existing descriptor without writing anything (`DoMedia.ts:368-371`). So "the uploader" is a set of keys, and is unknown for every blob stored so far.
- **Design (revised by the review):**
  1. **Tenant in every key.** On every accepted upload, including the dedup short-circuit, write `_uploads/<tenant>/<sha256>/<pubkey>` (empty, or `{uploaded}`). That is Buzz's order (`upload_record.rs:10-14`) minus the event id. The earlier draft left the tenant out, which would let one tenant's admin take down bytes another tenant also holds.
  2. **Uploader delete** (signer has a marker for this tenant): remove that marker. Remove the bytes and `_public/<tenant>/<sha>` only when no marker remains under any tenant. The bytes are shared across tenants, as in Buzz.
  3. **Takedown** (signer is the relay owner or an admin of this tenant): remove this tenant's markers and public mark. Remove the bytes when no other tenant holds a marker. With one tenant in production that means the bytes go at once.
  4. **Legacy blobs** with no markers, including the 226 copied blobs, can be deleted only by takedown.
  5. **Admission first**, so a banned uploader cannot delete.
- **One authorization call (review).** A delete makes one internal call to the object, for example `/__internal/media/authorize-delete`, that answers admission, the signer's role and token consumption together.
- **One-time delete tokens (review; idea from blossomflare, `src/worker/blobs.ts:300-308`).**
  - The object stores each used delete token's event id in its SQLite. A second `DELETE` with the same id answers 401.
  - Each id is kept until `created_at + 3600` at most, because the verifier accepts any future `expiration` (`DoMedia.ts:238-240`) and a far-future one would otherwise pin the row for years.
  - An R2 conditional put is not used: it would need lifecycle clean-up, and whether the binding supports create-if-absent is unchecked.
- **Upload racing a delete (review; no lock, and no 409 on upload).** No Buzz client expects a 409 from `PUT /upload`. The uploader always has the bytes in hand, so the upload can always be made to win:
  - **Upload:** write the marker first, put the bytes if absent, then `head` again and put them again if they vanished.
  - **Delete:** remove the marker, list the markers, and move the bytes to `_trash/` if none remain. Then list again, and restore from `_trash/` if a marker has appeared.
  - blossomflare runs every upload and delete through a Durable Object per blob (`coordinator.ts`). We do not, because keeping media out of a Durable Object is the point of this move.
- **Irreversible, so soft delete.** Media is outside the nightly backup and R2 does not version objects.
  - Move the bytes to `_trash/<sha>.<ext>` and expire `_trash/` with an R2 lifecycle rule (for example 30 days). The lifecycle rule is bucket configuration, so it is the owner's.
  - **(review)** The R2 binding has no copy, so the move is a streamed `get` and `put`, then a `delete`.
  - **(review)** Takedown also needs a **hard-purge** variant with no `_trash/` stage, because 30 days of retention is wrong for illegal content.
  - **(review)** Document that an uploader's "deleted" file stays recoverable for 30 days, and stays in browser caches for up to a year (section "What the code does today").
- **Alternative for the records (review; the owner's choice).** Uploader records could live in the tenant object's SQLite instead of R2 markers.
  - **For:** they are transactional and tenant-scoped for free, and the imeta check becomes a local lookup instead of an R2 `list` and `head` per tag (`DoMedia.ts:679-686`).
  - **Against:** collecting bytes no tenant references means asking every tenant's object, where R2 markers need only a list. Each delete or upload also adds an object write.

  I lean to R2 markers, because the bytes are shared across tenants. Either way the records need adding to the nightly backup (`DoBackup.ts:5-10`).
- **Not covered:** deleting a blob does not delete the events that reference it. Those show broken media. A takedown that should also remove the message is a NIP-09 or 9005 action, separate from this route.
- **Prune** of unreferenced blobs is a later step. It needs the set of hashes the object's events reference, which an alarm could compute. BUD-12 `/list/<pubkey>` is "optional and unrecommended": skip it.
- **Effort:** about 2 days, with tests. **Owner:** the deploy, the lifecycle rule, and the policy (may an uploader delete when others reference the blob? I recommend yes, because the bytes stay until the last uploader deletes).

**The 226 blobs without metadata (revised by the review): split into a repair now and a key scheme before delete.**

- **Repair now.** They are every blob the bucket holds (production facts: 226 blobs, about 3 MB, none with `customMetadata`), so every stored blob answers 404 today.
  - A one-off rewrite run by the owner fixes them: `get`, sniff with the relay's own `sniff` and validators, then `put` with `customMetadata`.
  - It takes about an hour for 3 MB. It is a production R2 write, so it needs the lock and the owner's word.
  - **Check the keys first.** The relay finds a blob with the list prefix `<sha>.` (`DoMedia.ts:437`), so a bare `<sha>` key is never found, whatever its metadata. buzz-school's `copy-media.ts` writes `<sha256><ext>` (buzz-school `stacks/relay-do/README.md:110`), which must mean `<sha>.<ext>` with the dot.
  - A blob the validators refuse (for example one carrying EXIF) should be reported, not repaired.
- **Fix the tenant-scoped key scheme before the delete work.** The full per-tenant sidecar read gate (`_meta/<tenant>/<sha>.json`, Buzz's design) can wait. But the uploader and public markers must carry the tenant from the first key written (above). The sidecar gate changes the read path and imeta lookup, so it is a separate design (about 2 days).

## 4. Cost and effort

Spend is about $0 for every option. There are 226 blobs, about 3 MB (buzz-school `docs/verification/production/2026-12-19-relay-cutover.md:57-63`), well inside R2's free tier (approximate list prices, verify before relying on them: 10 GB stored, 1 M class-A and 10 M class-B operations a month free; egress free). Option B lowers object duration, because uploads no longer keep the object awake. A gated read adds one internal admission request; a public read removes the object's part entirely.

| Work | Effort | Repository | Owner's part |
|---|---|---|---|
| Repair the 226 blobs (review: do first) | about 1 hour, plus a key check | buzz-school script, or a one-off | the production R2 write, under the lock |
| B: media in the front Worker | 3 to 4 days | nostr-effect, as the `blossom-effect` package | deploy through buzz-school `stacks/relay-do`; confirm the plan's CPU budget; the admission cache TTL |
| BUD-12 delete with uploader records, one-time tokens, hard purge | about 2.5 days | nostr-effect | deploy; the `_trash/` lifecycle rule; the delete policy; where the records live |
| Shared stripper (JPEG, PNG, WebP, orientation) | about 1.5 days | nostr-effect, consumed by buzz-school | npm release (`pnpm run release`, needs the publish token) |
| BUD-05 `PUT /media`, server-side strip (optional) | about 1.5 to 2 days after the stripper | nostr-effect | deploy; the policy to have a transforming endpoint |
| Public tier (optional, deferred) | about 1.5 days | nostr-effect | the policy: whether it exists and who may mark |
| C: separate Worker instead of B | 5 to 8 days | new repository or script | a new Worker, stack, route and binding, and two deploys to keep in step |

All production deploys go through the buzz-school relay-do stack, with the lock and the owner's word. None of this needs a new secret.

## 5. Images with metadata, and WebP (owner's follow-up)

### 5.1 Could the relay strip instead of refusing?

Technically yes, for all three formats, structurally and without a codec. The stripper is the same walk the validators already do (`DoMediaValidation.ts:305-435`), emitting kept segments instead of throwing. The question is which hash wins.

- **On `PUT /upload`: no.**
  - The signed `x` and `X-SHA-256` name the sent bytes, and the relay checks them before anything else (`DoMedia.ts:352-364`). If it then stored the stripped bytes, the blob key, the descriptor `sha256` and `url`, and every later imeta `x` would have to be `sha256(stripped)`. The signed hash would name nothing.
  - A client that puts its own hash in imeta gets "imeta references nonexistent blob" (`DoMedia.ts:696-697`). Buzz clients are written against a relay that refuses (#2006), so they never expect a different hash back.
  - BUD-02 and BUD-11 do not forbid a server from storing something else, but the descriptor then names a blob the client never committed to, which is the opposite of the content addressing `/upload` exists for.
  - Buzz upstream would not accept this.
- **On a new BUD-05 `PUT /media` (`t=media`): yes.**
  - That endpoint is defined as transforming. The token's `x` names the original, so the relay checks the received body against it exactly as now.
  - The stored blob, the descriptor and all imeta use `sha256(stripped)`. The client must take the hash from the descriptor, which BUD-05 clients already do.
  - Dedup works because stripping is deterministic: the same original always gives the same stripped hash.
  - `HEAD /media/<original>` stays 404. That is correct, because the original is never stored.
  - Buzz has no such route (`buzz-relay/src/router.rs:286-293`), so it is additive. Whether upstream would take it is unknown. **Flagged.**

### 5.2 WebP stripping

What it involves (Buzz's `strip_animated_webp_metadata`, `media_animated.rs:360-415`, is the reference):

1. Walk the RIFF chunks after `RIFF....WEBP`. Keep `VP8 `, `VP8L`, `VP8X`, `ALPH`, `ANIM` and `ANMF`; drop `EXIF`, `XMP ` and `ICCP`, plus any unknown chunk, because the relay's allowlist refuses those anyway (`DoMediaValidation.ts:428`).
2. Clear the VP8X flag bits ICC `0x20`, EXIF `0x08` and XMP `0x04` (`media_animated.rs:14`, the same mask the validator checks at `DoMediaValidation.ts:430`). Keep alpha `0x10` and animation `0x02`. The canvas size stays.
3. Rewrite each kept chunk with its padding byte set to zero for odd lengths. Rewrite the RIFF size as `total - 8`. The validator requires it to be exact (`DoMediaValidation.ts:418`). Drop trailing bytes.

Edge cases:

- **Animation.** `ANMF` frames nest their own chunks, and the relay refuses anything in a frame but `ALPH`, `VP8 ` and `VP8L` (`DoMediaValidation.ts:394-413`). So the stripper must recurse into each frame (Buzz: `strip_anmf_metadata`, `media_animated.rs:313`).
- **Alpha.** A lossy image with an `ALPH` chunk keeps it, and the alpha flag stays set. A VP8X file without metadata and without alpha or animation is still valid with zero flags, so no conversion to a simple-format file is needed.
- **EXIF orientation.** Dropping the EXIF chunk drops the rotation, so a portrait phone photo shows sideways. Baking the rotation in needs decoding and re-encoding, which a structural stripper cannot do. Buzz refuses animated files with non-identity orientation for the same reason (`media.rs:214-229`).
  - **(review)** Refusing every still image whose orientation is not 1 would reject most portrait phone photos.
  - So the stripper returns a typed result: stripped bytes, or "needs re-encode (orientation N)". Read the orientation with a port of `exif_orientation`, `media_animated.rs:38`.
  - The package ships an optional browser helper that re-encodes through a canvas with the rotation applied, the way Buzz desktop does with its decoder (`media.rs:275`).
  - Callers with no decoder refuse with a clear message. Animated files with a rotation are always refused, as in Buzz.
- **The same orientation bug exists today in buzz-school's JPEG stripper.** `sanitizeJpeg` drops every APP1 segment, EXIF orientation included (`packages/family-service/src/lessons/core/image.ts:38`). So a rotated phone JPEG is accepted and then displays sideways. The shared module should detect this and refuse, or use a decode path where one exists (a browser canvas, or `sharp` under Node).
- **ICC in an animated file.** See 5.3.

Estimate:

- **In the server:** about 1 day for WebP alone, on top of the BUD-05 route (about 1 day for the route, its auth and tests) and the JPEG and PNG walkers (about 0.5 day, ported from the validators).
- **As a shared client library:** about 1.5 days for JPEG (exists), PNG (exists), WebP (new), orientation detection and tests. It is pure TypeScript with no codec, so it runs in Node, browsers and Workers. Put it in the `blossom-effect` package as `blossom-effect/sanitize` (spec), and replace buzz-school's generated copy (`image.ts:1`) with an import.
- **Server-side stripping then reuses the same module**, so the two estimates mostly overlap: about 2.5 to 3 days for both.

### 5.3 ICC profiles

The relay, like Buzz, forbids ICC in all three formats:

- JPEG: APP2 falls in `0xe1..0xed` (`DoMediaValidation.ts:344`).
- PNG: `iCCP` (`DoMediaValidation.ts:382`).
- WebP: the `ICCP` chunk and the VP8X flag `0x20` (`DoMediaValidation.ts:428,430`).

Buzz accepts the colour cost for still images: its re-encode drops the profile (`media.rs:261-283`). For animated files it refuses rather than shift colours (`media.rs:230-243`).

Keeping ICC while dropping EXIF, GPS and XMP is **mostly safe for privacy**. A profile is colour data, and the location and camera data are in EXIF and XMP. But a profile can carry free text: the `desc`, `cprt` and `dmdd` tags, and sometimes a device or vendor name. It is a narrow channel, not a clean one.

It is also a **fork from the Buzz contract**: the relay would accept files that upstream Buzz refuses. That only matters if the blobs are ever served to or mirrored by a Buzz relay.

Recommendation:

- **Keep refusing ICC in the relay. Have clients drop it**, accepting a small colour shift on Display P3 photos, which then render as sRGB.
- For PNG the client can do better: replace an sRGB `iCCP` with the allowed `sRGB` chunk (`DoMediaValidation.ts:360-362`).
- **(review) Drop the idea of an allowlist of standard profiles.** sRGB and Display P3 profiles exist in many byte-different variants, so a hash allowlist would reject most real files while still forking from Buzz. If wide-gamut colour is ever wanted, the only sound route is a decode-and-convert step in the client (the canvas helper above, with a colour-managed canvas), not an exception in the relay.

### 5.4 Recommendation for stripping

**Strip in the client, through one shared module, and keep the relay refusing on `/upload`.** Add the server-side BUD-05 `PUT /media` only if a client cannot run the module (for example a third-party Blossom client). Then do both: the same module runs in the client and in the relay.

| | Effort | Owner's part |
|---|---|---|
| Client only, shared module (recommended) | about 1.5 days | npm release; buzz-school adopts it in its next deploy |
| Server only (BUD-05 `PUT /media`) | about 2.5 days | relay deploy; the policy of a transforming endpoint |
| Both | about 3 days | both of the above |
| Canvas re-encode helper for rotated photos (review, optional) | +0.5 day | none |

## 6. Presigned and capability URLs (owner's follow-up from buzz-school)

Context from buzz-school, verified there:

- Lesson files and chat pictures no longer come from the relay. The family service keeps its own R2 buckets and hands out S3 presigned links, after checking access in its own database:
  - lesson files: 300-second GET links (`docs/features/lesson-files.md:8,28`);
  - chat pictures: five-minute PUT and GET links (`docs/features/chat-files.md:3,16`).
- Chat pictures moved off the relay because the relay has no delete.
- The relay is now only a fallback: the web's `BlossomClient.getBlob` fetches with a signed `t=get` header, checks the hash and keeps the bytes (`packages/web/src/lib/blossom.ts:310-334`). A browser `<img src>` cannot send that header.

### 6.1 Does any spec or server define them?

**Blossom: no capability URLs, but an optional redirect.**

- BUD-11 carries the token only in a header: "Using the `Authorization` HTTP header, the authorization token MUST be encoded as Base64 URL-safe without padding". No BUD defines a token in the query string (`?auth=`, `?token=`), or a presigned or expiring URL. The `expiration` tag lives inside the signed event, not in a URL.
- BUD-01's "Proxying and Redirection (Optional)" allows `GET /<sha256>` to answer a 3xx (307 or 308) that "MUST redirect to a URL containing the same sha256 hash as the requested blob". The destination "MUST set the `Access-Control-Allow-Origin: *` header". The status table lists 307 as "temporarily available from another URL containing the same sha256".

**Buzz: nothing either.**

- The Buzz source has no presign or query-token code (`crates/buzz-media`, `crates/buzz-relay/src/api/media.rs`).
- The desktop client fetches media natively with the auth header and hands the bytes to the webview (`desktop/src-tauri/src/commands/media_fetch_cancellation.rs:76-95`). That is how Buzz avoids the `<img src>` problem.

**Other servers make reads public instead.**

- hzrd149's `blossom-server`: `GET /:sha256` auth is "Optional". Its S3 store has an optional `publicURL` redirect "instead of proxying": an unsigned prefix that assumes a public bucket.
- `route96`: its examples read blobs with no auth.
- blossomflare: `handleGetBlob` checks no token (`src/worker/blobs.ts:50`); only upload, mirror and delete do (`:199,250,284`).
- `cf-blossom`: GET and HEAD need no auth.

None of these gates reads by membership the way Buzz does, so none has needed capability links.

### 6.2 Option R: capability URLs issued by the relay

**Shape.**

- **Mint.** `POST /media/links` with a `t=get` proof (scoped by `x` tags or a `server` tag) and a list of hashes, at most 50, like buzz-school's links route. For each blob the caller may read, it answers:

  ```
  /media/<sha>.<ext>?exp=<unix>&kid=<n>&sig=<HMAC(key[kid], tenant|sha|ext|exp)>
  ```

  - Minting runs admission once (one hop to the object).
  - `exp` is rounded up to a 5-minute window, so repeated mints in the same window give the same URL, which browsers can cache.
- **Read.** A `GET` or `HEAD` with a valid, unexpired `sig` and no `Authorization` header is served by the front Worker after one HMAC check. It needs no hop to the object.
  - The blob must still exist and must not be in `_trash/`, so a delete takes effect at once.
  - Responses carry `Cache-Control: private, max-age=<seconds left>` and `Referrer-Policy: no-referrer`, plus today's headers (`DoMedia.ts:417-425`).

**Security.**

- **Leaks.** A link is a bearer credential until it expires: copy and paste, logs, browser history, and the `Referer` header (hence `no-referrer`).
- **Expiry.** Short: 300 s, as buzz-school's own links.
- **Revocation on delete:** immediate, because the read checks the blob still exists.
- **Revocation on ban:** not immediate. A banned member's links keep working until they expire, at most 300 s. Making a ban instant would mean an admission hop on every read, which removes the point of the links. This is the same trade buzz-school's presigned links make.
- **Revoke everything:** rotate the key (`kid`).
- **Scope.** The signature names tenant, hash and extension, so a link cannot be widened to another blob or another tenant.

**Buzz compatibility.**

- Additive and fork-only. Buzz clients never call `/media/links`, and `/media/<sha>.<ext>` with a `t=get` header behaves exactly as before.
- Links must never be written into events. imeta's `isLocalMediaUrl` already refuses `?` (`DoMedia.ts:553`), so a link in an `imeta url` is rejected, which is the right outcome.
- Upstream is unlikely to want it, because its own client fetches natively.

**Cost.**

- About 2 to 2.5 days after placement B (stage 2): the mint route, HMAC with key ids, the read path, and tests for expiry, tampering, a deleted blob and the wrong tenant.
- **Owner:** a new secret, the HMAC key, bound in buzz-school's `stacks/relay-do`; the TTL; and whether every member may mint.

**Would it let the web drop its own copies of relay blobs?**

- **Only for media whose rule is "any member of the relay may see it".** The relay's read gate is relay membership: any member may read any hash (`DoMedia.ts:428-434`).
- buzz-school's lesson and chat files are gated per course and per channel, in the family service's database (`lesson-files.md:8`). The relay cannot make that decision without learning buzz-school's access rules.
- So capability links would let the web show relay-hosted, community-wide media in `<img>`. They would not replace the family service's buckets for course or channel files, and should not.

**A cheaper alternative with no relay change: a service worker.**

- The web registers a service worker that intercepts `/media/` requests and adds an `Authorization` header.
- The header carries a `t=get` token scoped by a `server` tag, which covers every blob on the host (`verifyGetScope`, `DoMedia.ts:247-253`). It is minted on the page once an hour (the proof window, `DoMedia.ts:171`) and posted to the worker.
- Then `<img src="https://relay.b4uni.com/media/<sha>.<ext>">` works as is.
- Cost: about 1 day in buzz-school, and nothing in the relay.
- Limits:
  - the first image load waits for the worker to be active;
  - the token can be read by any script on that origin, the same exposure the page's signer already has;
  - it does nothing for links opened outside the app.

### 6.3 Option S: 302/307 to an R2 presigned URL

BUD-01 allows it: a 307 to a URL containing the same hash, with `Access-Control-Allow-Origin: *` set on the R2 bucket's CORS rules. The R2 key `<sha>.<ext>` contains the hash, so the presigned URL qualifies.

But it does **not** solve the `<img src>` problem. The first request to the relay still needs the `t=get` header to get the redirect. Only clients that can already send the header benefit, and they get the bytes from the Worker anyway.

Against streaming from the front Worker (section 1, B):

| | Stream from the front Worker | 307 to R2 presigned |
|---|---|---|
| Bytes through the Worker | yes. Cheap: a streamed R2 body costs little CPU, and egress is free | no |
| Secrets | none (binding only) | R2 S3-API keys in the Worker, a new secret |
| Security headers (`DoMedia.ts:417-425`) | all kept | only what signed overrides can set (`response-content-type`, `response-content-disposition`, as buzz-school does, `lesson-files.md:28`); no CSP or `nosniff` |
| Ban | applies on every read | the link outlives it for its lifetime |
| Caching | per URL | none (a new signature each time) |
| Redirect handling | n/a | every client must follow a cross-origin 307 |
| Effort | part of stage 2 | about 1.5 days, plus the R2 key and the bucket CORS rule (owner) |

**Not recommended.** With a 32 MiB cap it saves nothing that matters, and it costs a secret, headers and ban latency.

### 6.4 Public tier against capability links, for catalog tutor pictures

These are public and immutable: they appear on signed-out pages and in shared links, and they should be cached hard.

- **Capability links do not fit.** They expire, so they cannot sit in static HTML, social previews or a stored catalog. Every viewer needs a mint first, and a signed-out visitor cannot mint.
- **A public tier fits.** buzz-school PR #2012 already recommends a separate R2 bucket bound to FamilyCore and served at `/public/catalog/pictures/<name>`, with an approval step and a delete. A public bucket on a custom domain is the equivalent if it is ever served from the relay side (section 3).
- **Either way, not the relay bucket.** Its reads are gated by design, and it holds members' media.

### 6.5 Recommendation

1. **Do not build Option S.**
2. **Do not build Option R now.** buzz-school's own buckets with presigned links stay the answer for gated files. The access rule (course, channel, approval) lives in the family service, and the rule must decide who gets a link.
   - Build R only when a web client must show relay-hosted, community-wide media in `<img>`, and the service-worker approach is not enough.
   - Then: about 2 to 2.5 days after stage 2. **Owner:** the HMAC key secret, the TTL, the mint policy, the deploy.
3. **For the relay fallback in the web today, the service worker** (about 1 day in buzz-school, no relay change) is the cheapest way to make `<img>` work, if it is needed at all.
4. **Catalog pictures:** a public bucket owned by FamilyCore (PR #2012), not the relay.
5. **What nostr-effect should build for this:** BUD-12 delete (section 3), because "no delete" is why chat pictures left the relay. Nothing else.

## Open questions (my recommendation in each, after the review)

1. **Placement:** the front Worker in the same script (B), with the code in the `blossom-effect` workspace package (owner's decision). Keep a rollback flag for one deploy. The owner deploys it, after confirming the CPU budget of the account's plan.
2. **Upload limiter after the move (changed):** take the slot in the object through the admission call. It stays exact, keeps `Retry-After`, needs no new binding, and a per-isolate budget of in-flight bytes guards memory. The Rate Limiting binding is the fallback.
3. **Admission cache in the Worker:** none at first. If ever, positive answers only, at most 30 s. That is a ban-latency policy, so it is the owner's.
4. **Public tier:** do not build it now. If built, prefer a separate public bucket on a custom domain; per-tenant markers with a short `max-age` are the alternative. Never presigned URLs.
5. **Delete (changed):** BUD-12 with tenant-scoped uploader records, one-time tokens in the object's SQLite, and the no-lock race protocol. Takedown by the owner or admins, with a hard-purge variant. A 30-day `_trash/` for everything else. The owner decides the lifecycle rule, the policy, and whether the records live in R2 markers (my lean) or in the object's SQLite.
6. **BUD-05 `PUT /media`:** only if a client cannot strip. Whether upstream Buzz would take it is unknown.
7. **ICC (changed):** keep refusing, and drop the allowlist idea.
8. **The 226 blobs (changed):** repair them now with a one-off rewrite run by the owner, after checking their keys. The per-tenant sidecar read gate can wait, but every new key carries the tenant from the start.
9. **Orientation (review):** the stripper returns "needs re-encode" rather than refusing outright, and the package ships an optional canvas re-encode helper.
10. **Presigned and capability URLs (section 6):**
    - no redirect to presigned R2 (S);
    - no relay capability links (R) until a web client needs community-wide relay media in `<img>`, and a service worker in buzz-school (no relay change) is tried first;
    - gated course and channel files stay in buzz-school's own buckets;
    - catalog pictures in a public bucket owned by FamilyCore.
