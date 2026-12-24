# Where should the relay's Blossom media live?

Date: 2026-12-24. Status: research brief; nothing built or deployed. Production was touched only by unauthenticated public requests to `relay.b4uni.com` (results below). No upload, no write, no deploy, no secret.

Scope: the Buzz-compatible Blossom surface of the Durable Object relay, `src/relay/backends/cloudflare/DoMedia.ts` and `DoMediaValidation.ts`, as pinned in production (`ae04727`, the same as fork `main` `472c575` for `src/relay/backends/cloudflare/`). It answers buzz-school PR #2012 (`docs/research/2026-12-24-blossom-picture-store.md`), which listed five limits: gated reads, no delete, metadata refused instead of stripped, blobs without `customMetadata` answering 404, and every media request running in the relay's one Durable Object.

Upstream references: `~/repos/buzz` at `5dc693aea`; Blossom BUD-01, 02, 05, 11 and 12 (all `draft`, `github.com/hzrd149/blossom/buds/`).

## Answer in short

- **Placement: move media out of the Durable Object into the relay's own front Worker, in the same script and the same repository.** Media requests are stateless apart from one question, "may this key use the relay?", and that question already has an internal door (`ADMISSION_PATH`). The bucket is already bound to the same script. This takes media's CPU and memory off the single writer that serves every socket, and leaves the Buzz contract, the host, the paths and the deploy unchanged. A separate Worker or repository adds a deploy and a service binding but buys nothing more. An off-the-shelf Blossom server would break the Buzz contract.
- **Metadata: keep stripping in the client and keep refusing it in the relay on `PUT /upload`.** That is Buzz's deliberate design (#2006). Stripping on `/upload` would store bytes whose hash is not the one the client signed. If server-side stripping is wanted, add it as a separate BUD-05 `PUT /media` route that is clearly a transforming endpoint. Put the stripper (JPEG, PNG and WebP, including orientation detection) in one shared TypeScript module in nostr-effect that buzz-school also uses.
- **Public reads: defer them.** If a consumer needs them, use a per-blob public marker set only by the relay owner or admins, served from the front Worker without waking the object. **Delete: add BUD-12 `DELETE /<sha256>` now**, for the relay owner or admins (takedown) and for the uploader. It needs an uploader record, which the relay does not write today.
- **Effort:** move to the front Worker, about 3 to 4 days. Delete, about 2 days. Shared stripper with WebP, about 1.5 days. Public tier, about 1.5 days if wanted. Spend stays at about $0. Every deploy, the delete policy and any public tier are the owner's.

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

**Backups.** The nightly backup does not cover media: `DoBackup.ts` writes only to the `BACKUP` bucket and never reads `MEDIA`. A delete is therefore permanent.

## 1. Placement

### Coupling cost of staying in the Durable Object

- **One thread for everything.** The object is the one writer for every publish, REQ, AUTH and admission question of the tenant. A 32 MiB upload is hashed and walked byte by byte by the JPEG, PNG, WebP, GIF or MP4 validator (`DoMediaValidation.ts:305-460` and the MP4 walker) on that same thread. While it runs, no socket message is processed. Reads are cheaper, but each still holds the object for three R2 round trips.
- **Memory.** The isolate's memory is shared by the object's state and every buffered upload. The limiter allows 2 uploads in flight per key (`DoMedia.ts:76`), with no global cap. Ten members uploading 32 MiB videos at once is about 640 MiB of buffers in one isolate. If the isolate exceeds its memory limit, Cloudflare resets the object, and **every WebSocket of the community drops**, not only the uploads. This is the strongest argument for moving.
- **Hibernation and duration.** Any HTTP request wakes a hibernated object. That runs the constructor and `restoreConnections` under `blockConcurrencyWhile` (`NostrRelayDO.ts:353`) and bills duration while the request runs. A slow client trickling a 32 MiB body keeps the object awake for the whole upload.
- **The import gate.** While an import is open, media answers 503 like everything else (`NostrRelayDO.ts:1112-1114`). That is correct for gated routes. A public tier would not need it.

### Options

| | A. Stay in the DO | **B. Front Worker, same script (recommended)** | C. Separate Worker or repository | D. Off the shelf |
|---|---|---|---|---|
| What moves | nothing | `isMediaRoute` handled in `worker.ts` before `stubFor`; the object answers only admission | new script (e.g. `b4u-media`), routed on `relay.b4uni.com/media/*` and `/upload`, bound to `RelayAuthority` | `blossom-server`, `route96`, or a hosted Blossom service |
| Buzz contract (`buzz-relay/src/api/media.rs:3-7`) | kept | kept: same host, paths, auth and errors | kept, but the route split on one host has to be maintained | **broken**: no `/media/<sha>.<ext>` paths, no `t=get` member gate, no `/media/upload` alias, no imeta verification against the bucket |
| Membership | in-process | internal `POST ADMISSION_PATH` to the tenant stub (`NostrRelayDO.ts:1071-1080,1301-1320`), as `requestAdmission` does (`RelayAuthority.ts:92-113`) | RPC `RelayAuthority.admission` over a service binding (`entry.ts:39-41`), the git gateway's pattern (`worker.ts:53-55`) | none: a proxy in front would be needed anyway |
| imeta verify | unchanged | unchanged: the object keeps its `MEDIA` binding, read-only use | unchanged: the relay script still binds the bucket | lost |
| Upload limiter | exact, in memory | no longer exact (see below) | same as B | its own |
| Data residency (`us`) | kept | kept | kept | lost if hosted |
| New infra | none | none: the Worker already has `env.MEDIA` (one env for the script, `alchemy.run.ts:61-63`; buzz-school `stack.ts:37`) | a Worker, a stack, a route, a binding | a host |
| Effort | 0 | **3 to 4 days** | 5 to 8 days | proxy plus migration, and still incompatible |

**Why B over C.** The media code is pure functions over a `MediaBucket` and a `MediaContext` (`DoMedia.ts:41-157`). B moves the call site, not the code. C would duplicate the validation, imeta rules, contract tests and `scripts/verify-cf.sh` coverage across two deploys, and every Buzz contract change would need two coordinated releases. A separate package only pays off if a second consumer outside this relay appears. None exists.

**Changes B needs:**

1. `MediaContext.isMember` becomes async (`DoMedia.ts:153-156`). The front Worker implements it with a call to the tenant's `ADMISSION_PATH` carrying `INTERNAL_HEADER` (the same body as `requestAdmission`: `pubkey`, `authTag`, `authCreatedAt`). An error or a 503 during an import must fail closed as 503, never be read as a refusal (`RelayAuthority.ts:10-13`).
2. In `worker.ts`, after the internal-path and import checks and the `ALLOWED_HOSTS` check, route `isMediaRoute` to `handleMediaRequest` with `env.MEDIA`. Add the CORS headers that the object builds today (`NostrRelayDO.ts:2052-2056`).
3. Remove the media branch from the object's `fetch` (`NostrRelayDO.ts:1155-1163`). Keep the bucket for `createMediaImetaModule`.
4. **Limiter (open question).** In-memory counting is no longer exact across Worker isolates. I recommend option a.
   - **a.** The Workers Rate Limiting binding, keyed by pubkey, limit 30 per 60 s. It is approximate and counts per location. The "2 in flight" cap is dropped.
   - **b.** Have the admission call also take a slot in the object's existing `UploadLimiter`, which keeps the count exact. Releasing the in-flight slot then needs a second call.

   Option a is a new binding in buzz-school's `stacks/relay-do/stack.ts`, so it is the owner's.
5. **Admission caching (open question).** I recommend no cache at first. A positive answer cached for N seconds means a ban takes up to N seconds to reach media. If the extra hop matters, use at most 30 s, on the owner's word.
6. Tests: move the media cases of `DoMedia.test.ts` to the Worker path, keep the imeta tests in the object, then run `scripts/verify-cf.sh` with the Buzz relay e2e.

What it buys:

- Uploads, hashing and validation run in per-request Worker isolates. One bad upload kills one request, not the community's sockets.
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
- **If built, use a per-blob marker, not a prefix.** Buzz clients build `/media/<sha>.<ext>` URLs, so a `/media/public/...` prefix would give one blob two URLs, and imeta's `isLocalMediaUrl` (`DoMedia.ts:546-559`) would need a second form.
  - **Mark:** an empty object `_public/<sha256>`. R2 bindings cannot update `customMetadata` in place, so a marker avoids rewriting the blob. `parseMediaPath` (`DoMedia.ts:388-396`) and the `<sha>.` list prefix never reach `_`-prefixed keys.
  - **Serve:** a `GET|HEAD /media/<sha>[.ext]` with no `Authorization` header checks `_public/<sha>`. If the marker is present, the blob is served with `Cache-Control: public, max-age=31536000, immutable` through the Cache API, and the object is never woken. Otherwise the answer is 401 as today. Requests that carry a token keep the gated path unchanged.
  - **Who marks:** the relay owner or admins only. A member must not be able to publish a community's media to the world. Marking would be an admin-signed request (a NIP-98 `POST /media/<sha>/public`, or a `t=public` 24242 token, which Blossom does not define). The role check is one more internal call to the object (`membership.roleOf`, as `banContext` uses it, `NostrRelayDO.ts:641-647`).
  - **Effort:** about 1.5 days. **Owner:** the policy (who may mark, and whether the tier exists at all).

### Delete: BUD-12 `DELETE /<sha256>`

- **Spec.** BUD-11 and BUD-12: kind 24242, `t=delete`, and an `x` equal to the URL's hash is required. Multiple `x` tags must not delete several blobs. Answers: 200 or 204, 401 or 403 ("not allowed by server policy"), 404, 429, 503. Who may delete is server policy.
- **Also accept** `DELETE /media/<sha256>[.ext]`, so Buzz-style URLs work. Add `DELETE` to CORS (`NostrRelayDO.ts:2056`).
- **The gap.** The relay records no uploader. `customMetadata` has no pubkey (`DoMedia.ts:372-378`), and a re-upload of the same bytes returns the existing descriptor without writing anything (`DoMedia.ts:368-371`). So "the uploader" is a set of keys, and is unknown for every blob stored so far.
- **Design:**
  1. On every accepted upload, including the dedup short-circuit, write `_uploads/<sha256>/<pubkey>` (empty, or `{uploaded}`), in Buzz's layout (`upload_record.rs:10-14`) minus the event id.
  2. **Uploader delete** (signer has a marker): remove that marker. Remove the bytes and `_public/<sha>` only when no markers remain.
  3. **Takedown** (signer is the relay owner or an admin, by the role check above): remove the bytes, every marker and `_public/<sha>` at once.
  4. Legacy blobs with no markers, including the 226 copied blobs, can be deleted only by takedown.
  5. All of it goes through admission first, so a banned uploader cannot delete.
- **Irreversible.** Media is outside the nightly backup and R2 does not version objects. Recommend a soft delete: move the bytes to `_trash/<sha>.<ext>` and expire `_trash/` with an R2 lifecycle rule (for example 30 days). The lifecycle rule is bucket configuration, so it is the owner's.
- **Not covered:** deleting a blob does not delete the events that reference it. Those show broken media. A takedown that should also remove the message is a NIP-09 or 9005 action, separate from this route.
- **Prune** of unreferenced blobs is a later step. It needs the set of hashes the object's events reference, which an alarm could compute. BUD-12 `/list/<pubkey>` is "optional and unrecommended": skip it.
- **Effort:** about 2 days, with tests. **Owner:** the deploy, the lifecycle rule, and the policy (may an uploader delete when others reference the blob? I recommend yes, because the bytes stay until the last uploader deletes).

**The 226 blobs without metadata** are unaffected by placement. The repair is still the owner's choice (buzz-school brief, section 3). Writing Buzz-style per-tenant sidecars, `_meta/<tenant>/<sha>.json`, would fix them without rewriting the blobs and would also close the cross-tenant read. It changes the read path and imeta lookup, so it is a separate design (about 2 days). **Flagged, not recommended now.**

## 4. Cost and effort

Spend is about $0 for every option. There are 226 blobs, about 3 MB (buzz-school `docs/verification/production/2026-12-19-relay-cutover.md:57-63`), well inside R2's free tier (approximate list prices, verify before relying on them: 10 GB stored, 1 M class-A and 10 M class-B operations a month free; egress free). Option B lowers object duration, because uploads no longer keep the object awake. A gated read adds one internal admission request; a public read removes the object's part entirely.

| Work | Effort | Repository | Owner's part |
|---|---|---|---|
| B: media in the front Worker | 3 to 4 days | nostr-effect | deploy through buzz-school `stacks/relay-do`; the Rate Limiting binding if chosen; the admission cache TTL |
| BUD-12 delete with uploader records | about 2 days | nostr-effect | deploy; the `_trash/` lifecycle rule; the delete policy |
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
- **EXIF orientation.** Dropping the EXIF chunk drops the rotation, so a portrait phone photo shows sideways. Baking the rotation in needs decoding and re-encoding, which a structural stripper cannot do. Buzz refuses animated files with non-identity orientation for the same reason (`media.rs:214-229`). The stripper should do the same for any image whose orientation is not 1 (port `exif_orientation`, `media_animated.rs:38`).
- **The same orientation bug exists today in buzz-school's JPEG stripper.** `sanitizeJpeg` drops every APP1 segment, EXIF orientation included (`packages/family-service/src/lessons/core/image.ts:38`). So a rotated phone JPEG is accepted and then displays sideways. The shared module should detect this and refuse, or use a decode path where one exists (a browser canvas, or `sharp` under Node).
- **ICC in an animated file.** See 5.3.

Estimate:

- **In the server:** about 1 day for WebP alone, on top of the BUD-05 route (about 1 day for the route, its auth and tests) and the JPEG and PNG walkers (about 0.5 day, ported from the validators).
- **As a shared client library:** about 1.5 days for JPEG (exists), PNG (exists), WebP (new), orientation detection and tests. It is pure TypeScript with no codec, so it runs in Node, browsers and Workers. Put it in nostr-effect as an exported module (for example `nostr-effect/media-sanitize`, under `src/core/`, with a thin wrapper), and replace buzz-school's generated copy (`image.ts:1`) with an import.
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
- If the owner wants wide-gamut colour kept, the narrow safe form is an allowlist of known standard profiles (sRGB IEC61966-2.1 and Display P3), matched by hash in both the relay and the stripper. Never accept arbitrary profiles. **Owner's policy; flagged.** It is about 0.5 day on top of the stripper.

### 5.4 Recommendation for stripping

**Strip in the client, through one shared module, and keep the relay refusing on `/upload`.** Add the server-side BUD-05 `PUT /media` only if a client cannot run the module (for example a third-party Blossom client). Then do both: the same module runs in the client and in the relay.

| | Effort | Owner's part |
|---|---|---|
| Client only, shared module (recommended) | about 1.5 days | npm release; buzz-school adopts it in its next deploy |
| Server only (BUD-05 `PUT /media`) | about 2.5 days | relay deploy; the policy of a transforming endpoint |
| Both | about 3 days | both of the above |
| ICC allowlist (optional) | +0.5 day | the policy, because it diverges from Buzz |

## Open questions (my recommendation in each)

1. **Placement:** front Worker in the same script (B). I recommend it. The owner deploys it.
2. **Upload limiter after the move:** the Rate Limiting binding, approximate, with the 2-in-flight cap dropped. I recommend it, flagged: it is a new binding in the stack.
3. **Admission cache in the Worker:** none at first, and at most 30 s if needed. That is a ban-latency policy, so it is the owner's.
4. **Public tier:** do not build it now. If built: a per-blob marker, set only by the owner or admins.
5. **Delete:** build BUD-12 with uploader records, plus takedown by the owner or admins, with a 30-day `_trash/` lifecycle rule. The rule and the policy are the owner's.
6. **BUD-05 `PUT /media`:** only if a client cannot strip. Whether upstream Buzz would take it is unknown.
7. **ICC:** keep refusing. An allowlist of standard profiles only on the owner's word.
8. **Per-tenant sidecars**, which would fix the 226 blobs and the cross-tenant read: a separate design, not now.
