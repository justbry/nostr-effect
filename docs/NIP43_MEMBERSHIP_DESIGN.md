# Relay-wide membership (NIP-43 style) for the Cloudflare DO relay

Status: design only, no code. Scope: `src/relay/backends/cloudflare/`
(`NostrRelayDO.ts`, `DoNip29Host.ts`, `DoBuzzWire.ts`) plus an opt-in module in
`src/relay/core/nip/modules/`. Reference behaviour: Buzz (Rust), cited inline.

## 1. Goals and non-goals

Goals
- A relay-wide allow list: only listed pubkeys may hold an authenticated
  connection or use the HTTP bridge. Off by default.
- Wire-compatible with Buzz clients: kinds 13534 / 8000 / 8001 / 28936 / 9030-9032,
  HTTP invites (`/api/invites`, `/api/invites/claim`), Buzz refusal strings.
- Owner bootstrap from env, relay-signed roster, removal that actually drops
  live sockets in a hibernating DO.
- Keep contract buzz-school 48/48 green with the feature off.

Non-goals
- Replacing NIP-29 group or private-channel membership (separate layer, section 7).
- Per-message membership checks, paid/zap-gated joins, multi-relay rosters.
- Accepting client-signed 8000/8001 (section 11, decision 4).
- Node / Postgres host parity. This doc is DO only; the module is host-neutral
  so Node can adopt it later.

## 2. What the DO already has

- Storage: SQLite via `state.storage.sql` (`SqlStorage`), schema in `initDoSchema`
  and ad hoc `CREATE TABLE IF NOT EXISTS` in the constructor (`ws_auth`,
  `ws_subs`, `relay_meta`). Writes inside a request are synchronous, so
  `state.storage.transactionSync` gives atomic multi-row updates.
- Relay key: `loadOrCreateRelayKey` (DoNip29Host.ts ~254): `RELAY_PRIVATE_KEY`
  if set, else generated once and persisted in `relay_meta`. `nip29.relayPubkey`
  feeds NIP-11 `pubkey`; `getRelayInfo` already derives `self` from it.
- NIP-42 AUTH is always on: `openConnection` sends a challenge on accept and
  after a wake; `rejectUnauthenticated` answers `auth-required:` for
  REQ/EVENT/COUNT. `AUTH_REQUIRED=false` only relaxes group writes.
- Auth persistence: `persistConnectionState` writes `ws_auth(conn_id, pubkey)`
  after a handled AUTH; `restoreConnections` (run under `blockConcurrencyWhile`
  in the constructor) rebuilds auth and subs for sockets from
  `state.getWebSockets()`, forgetting rows whose socket is gone.
  Sockets carry the connection id as their hibernation tag
  (`state.getWebSockets(id)`).
- HTTP bridge: `POST /events`, `/query`, `/count` via `handleBridge`, identity
  from `authenticateHttp` (NIP-98, or `X-Pubkey` when `DEV_PUBKEY_HEADER=true`).
  `POST /api/invites/claim` exists as a stub that authenticates and always
  answers `403 {"error":"invite_invalid"}` (`handleInviteClaim`).
- `RELAY_SIGNED_ONLY_KINDS` in DoNip29Host.ts already refuses client-signed
  8000-8003, 13534, 13535, 44100, 44101 with `restricted: relay-only kind`
  (policy, ~line 961). 44100/44101 are the group member added/removed
  notifications and are `P_GATED_KINDS`.
- Opt-in module pattern: `Nip17Module` (`createModule`, appended to the DO
  module list in the constructor, not in `DefaultModules`). Tests use
  `node:sqlite` behind a `SqlStorage` shim (`DoCountPrivacy.test.ts`).

## 3. Data model

New tables, created idempotently by a `initRelayMembership(sql)` called from the
constructor next to `initDoSchema`. They exist even when enforcement is off, so
rollout needs no migration step and the roster can be pre-seeded.

```sql
CREATE TABLE IF NOT EXISTS relay_members (
  pubkey     TEXT PRIMARY KEY,            -- 64 hex
  role       TEXT NOT NULL CHECK (role IN ('owner','admin','member')),
  added_by   TEXT NOT NULL,               -- pubkey, or 'invite:<hash prefix>' / 'bootstrap'
  added_at   INTEGER NOT NULL             -- unix seconds
);

CREATE TABLE IF NOT EXISTS relay_invites (
  code_hash  TEXT PRIMARY KEY,            -- hex SHA-256 of the full code string
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  max_uses   INTEGER,                     -- NULL = unlimited, else 1..10000
  uses       INTEGER NOT NULL DEFAULT 0,
  revoked_at INTEGER
);

CREATE TABLE IF NOT EXISTS relay_invite_claims (   -- audit, prevents double count
  code_hash  TEXT NOT NULL,
  pubkey     TEXT NOT NULL,
  claimed_at INTEGER NOT NULL,
  PRIMARY KEY (code_hash, pubkey)
);

CREATE TABLE IF NOT EXISTS relay_claim_attempts (  -- rate limit, 10/min/pubkey
  pubkey     TEXT NOT NULL,
  at         INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS relay_claim_attempts_by_pk ON relay_claim_attempts (pubkey, at);
```

Notes
- Invite code: `"v2." + base64url_nopad(32 random bytes)`; only the SHA-256 is
  stored (Buzz parity), shown once at mint time. Use `crypto.getRandomValues`
  and `crypto.subtle.digest` (available in workerd), no new dependency.
- Rate limit: count rows in the last 60 s, delete rows older than 5 min on each
  claim. Count the attempt before verifying the code.
- Relay events (13534, 8000, 8001) are stored in the normal `events` table
  through the existing store; the tables above are the source of truth and the
  events are projections, same relationship as the NIP-29 projection kinds.
- Owner: `RELAY_OWNER_PUBKEY` is upserted as `owner` on every start
  (`INSERT ... ON CONFLICT DO UPDATE SET role='owner'`). If the owner env
  changes, the previous owner row is demoted to `admin`, never deleted.

## 4. Event kinds and flows

Signing and shape (all relay-signed events use the DO relay key):

| Kind | Meaning | Signer | Tags | Stored |
|---|---|---|---|---|
| 13534 | membership list (replaceable) | relay | `["-"]`, then `["member", pk, role]` per member | yes |
| 8000 | member added | relay | `["-"]`, `["p", target]` | yes |
| 8001 | member removed | relay | `["-"]`, `["p", target]` | yes |
| 9030 | admin: add member | owner/admin | `["p", target]` (+ optional `["role", ...]` ignored; role fixed to member) | no (command) |
| 9031 | admin: remove member | owner/admin | `["p", target]` | no |
| 9032 | admin: set role | owner | `["p", target]`, `["role", "admin"\|"member"]` | no |
| 28936 | leave request | the leaving user | `["-"]` | never stored |

`["-"]` is the NIP-70 protected tag. 13534 content is `""`.
Client submit of 8000/8001/13534 keeps today's `restricted: relay-only kind`.

Common mutation routine `applyMembershipChange(change)` (single code path for
add, remove, role, leave, claim), all inside one `transactionSync`:
1. Mutate `relay_members` (and invite counters if claim).
2. After commit: sign and store one fresh 13534 (replaces the previous one under
   replaceable-kind rules) and one 8000 or 8001 for add/remove. A role change
   re-signs 13534 only.
3. Broadcast the new events through the existing `broadcastEvents` path so
   `canRead` applies (section 6).
4. On remove/leave: `revokeSockets(pubkey, reason)` (section 5).

Flows
- Add (9030): reject if signer not owner/admin
  (`restricted: only relay owners/admins may add members`); role is always
  `member` (`invalid: role "owner" cannot be granted this way` if a role tag asks
  for owner); idempotent when already a member (OK true, `info: already a member`,
  no new events). Admins may only add members.
- Remove (9031): owner or admin; admins cannot remove admins or the owner
  (`restricted: admins may only remove members`); no self-removal
  (`invalid: use a leave request to leave the relay`); removing a non-member is
  OK true with `info: not a member`.
- Role (9032): owner only (`restricted: only the relay owner may grant admin`);
  never target the owner; role `owner` refused.
- Leave (28936): user-signed, ephemeral range, so carve it out of the
  "ephemeral = not stored, only broadcast" path exactly like Buzz does: a
  module `preStoreHook` returns a `replace`/handled action so it is never stored
  or broadcast. Checks, in order, with Buzz strings:
  `invalid: relay membership is not enabled` (enforcement off),
  `invalid: leave request timestamp out of range (delta=<n>s, max ±120s)`,
  `invalid: leave request must include NIP-70 protected event tag ["-"]`,
  `invalid: you are not a relay member`, `invalid: relay owner cannot leave`.
  Success: `OK true "info: you have left this relay"`, member removed, sockets
  revoked, fresh 8001 + 13534. Note `BuzzTimestampModule` (900 s) runs first;
  the leave check is the tighter 120 s window and must run inside the leave
  handler so its string is the one returned.
- Mint invite: `POST /api/invites`, NIP-98, owner/admin only
  (`403 {"error":"forbidden"}` otherwise). Body `{ttl_secs?, max_uses?}`:
  ttl default 72 h, min 60 s, max 30 days; `max_uses` null/absent = unlimited,
  else 1..10000; out of range is `400 {"error":"invalid_request"}`.
  Response `{"code":"v2....","expires_at":<s>,"max_uses":<n|null>}`. Admins can
  mint; revoke (`DELETE /api/invites/<hash>`) is optional for PR 2.
- Claim: `POST /api/invites/claim` body `{"code":"v2...."}`, NIP-98 by the
  joiner. Exempt from the membership check. Order: rate limit (429
  `{"error":"rate_limited"}`), hash, lookup. Already a member: 200
  `{"status":"already_member"}`, no use consumed. Else 403
  `invite_invalid` (unknown or revoked, also for any malformed code),
  `invite_expired`, `invite_exhausted`. Success inserts member, bumps `uses`
  atomically (`UPDATE ... SET uses = uses + 1 WHERE uses < max_uses OR max_uses
  IS NULL`; zero rows changed means exhausted), records the claim, runs
  `applyMembershipChange`, answers 200 `{"status":"joined","role":"member"}`.
  This replaces the always-403 stub in `handleInviteClaim`.
- Join without invite: not supported. Without a valid invite or an admin add, a
  non-member cannot join. Kinds 28934/28935 do not exist in Buzz and are not added.

## 5. Enforcement points

Config gate: `enforced = REQUIRE_RELAY_MEMBERSHIP === "true"`. When false every
check below is a no-op and the roster is still maintained.

1. WebSocket AUTH (the only socket check, Buzz parity). In
   `webSocketMessage`, after `handleRaw` on an `AUTH` frame that produced
   `OK true`, read the connection's `authPubkey`; if not a member, replace the
   response with `["OK", <authEventId>, false, "restricted: not a relay member"]`,
   clear the connection's `authPubkey` (the `ConnectionManager` entry) so
   `isAuthenticated` is false, and do not write `ws_auth` (skip
   `persistConnectionState` for that frame). The socket stays open and
   unauthenticated; further REQ/EVENT/COUNT get the existing `auth-required:`
   answer. Pre-auth REQ/EVENT/COUNT already do.
2. Hibernation restore. `restoreConnections` loads `ws_auth`; for each row whose
   pubkey is no longer a member (removed while the DO was evicted or between
   deploys) drop the row and close that socket with
   `restricted: you were removed from this relay`. This is the DB backstop for
   a missed live revoke. It runs before any request, under
   `blockConcurrencyWhile`.
3. HTTP bridge. In `handleBridge`, right after `authenticateHttp`, if enforced
   and the pubkey is not a member answer
   `403 {"error":"relay_membership_required","message":"You must be a relay member to access this relay"}`.
   Exempt: `/api/invites/claim`. `/api/invites` (mint) requires owner/admin, so
   it is checked separately and ordering is irrelevant. NIP-98 failure stays 401
   first. This check is per call, so `/events`, `/query`, `/count` are covered
   without touching their handlers.
4. ids / COUNT paths. `REQ` with `ids`, `COUNT`, `readableCountResponses`,
   and `POST /count`/`/query` all require an authenticated identity already, so
   they inherit points 1-3. No separate gate is added; the design depends on
   "unauthenticated means no REQ/COUNT" staying true. Add a regression test that
   a non-member HTTP `/count` returns 403 and a de-authenticated socket's
   COUNT returns `auth-required:`.
5. Removal/leave: `revokeSockets(pubkey, reason)`.
   - The in-memory `ConnectionManager` is lost on hibernation, so do not rely on
     it. Source of truth: `SELECT conn_id FROM ws_auth WHERE pubkey = ?`.
   - For each id: `for (const ws of state.getWebSockets(id)) ws.close(4403, reason)`
     (reason `restricted: you were removed from this relay` or
     `restricted: you left this relay`; Buzz wording "you left this relay"), then
     `forgetConnection(id)` (deletes `ws_auth` + `ws_subs`) and, if the runtime
     is live, the same `removeConnection`/`disconnect` calls `webSocketClose`
     makes. `ws.close` on a hibernated socket works through the hibernation API
     and fires `webSocketClose`, which is idempotent.
   - Before closing, send `["NOTICE", reason]` so clients that ignore the close
     code still see why.
   - Live subscriptions die with the socket; no separate sub purge is needed.
     A user with several sockets loses all of them.
   - Bridge callers are covered by point 3 on their next call.

Not enforced per message: a member removed mid-session loses the socket via
step 5; the AUTH check plus restore check is the backstop (Buzz parity).

## 6. Reads

- 13534: any authenticated connection may read it (Buzz). With enforcement on
  that means members only; with it off it is readable by any authenticated
  client, which exposes the roster to non-members. Recommendation in section 11.
- 8000/8001: broadcast to subscribers like any stored event but filter in
  `canRead`: the target (`p`), owner and admins only. Do not add them to
  `P_GATED_KINDS` (that set is the group 44100/44101 mechanism; reusing it
  couples the two layers). Add `RELAY_MEMBERSHIP_KINDS` and a separate check.
- 28936 and 9030-9032 are never stored, so they have no read path.

## 7. Interplay with NIP-29 groups and private channels

Two independent layers: relay membership answers "may this pubkey talk to the
relay at all"; group/channel membership answers "may it see this group".
Relay membership is checked first (AUTH, bridge); group `canRead`/write checks
run unchanged afterwards. Removing a relay member does not edit group state
(their group rows persist, but they cannot connect). Re-adding restores access.
The relay owner is not implicitly a group admin.

Collision handling, exact rules:
- 44100/44101 stay group-only: relay-signed, `h`-tagged
  (`["h", groupId]`), emitted by `DoNip29Host` `emitNotification`, p-gated.
  The membership module never emits or consumes them.
- 8000/8001 become relay-wide only: relay-signed, tags exactly `["-"]` and
  `["p", target]`, **no `h` tag**. `DoNip29Host` today only reserves 8000-8003 in
  `RELAY_SIGNED_ONLY_KINDS` and emits none, so no group code path needs to
  change. Add a unit test that fails if group code ever emits 8000/8001
  (assert any 8000/8001 in the store has no `h` tag), and a rule in the group
  host: ignore (do not project) any 8000/8001/13534 that carries an `h` tag.
- 8002/8003 and 13535 stay reserved for groups and untouched.
- Reuse the single `relay-only kind` policy: the membership module does not add
  its own rejection; it only needs the relay key to sign. To avoid two modules
  both claiming the relay key, export a `signAsRelay(template)` helper from the
  DO (wrapping the secret loaded by `loadOrCreateRelayKey`) and pass it to
  `createRelayMembership`. The membership module lives in a new
  `DoRelayMembership.ts` next to `DoNip29Host.ts`; the host-neutral kind list
  and `Nip43Module` live in `src/relay/core/nip/modules/Nip43Module.ts`.
- 9030-9032 do not overlap NIP-29 (9000-9020 range). `DoNip29Host` must not
  treat them as group moderation (they have no `h` tag; the group handler
  requires `h` for its kinds, so they fall through to the membership handler).
- Private channels (`DoPrivateChannels`) are group state; unaffected.

## 8. Config and startup failure

| Variable | Meaning |
|---|---|
| `REQUIRE_RELAY_MEMBERSHIP` | `"true"` enforces; anything else is off (default) |
| `RELAY_OWNER_PUBKEY` | 64-hex owner, upserted at start |
| `RELAY_PRIVATE_KEY` | 64-hex relay key; **required** when enforcing |

Add all three to `Env` and to the optional-env list in `alchemy.run.ts`.
Startup validation in the constructor, before `blockConcurrencyWhile` finishes:
if `REQUIRE_RELAY_MEMBERSHIP=true` and `RELAY_OWNER_PUBKEY` is missing or not
hex64, or `RELAY_PRIVATE_KEY` is missing, throw
`Error("REQUIRE_RELAY_MEMBERSHIP needs RELAY_OWNER_PUBKEY and RELAY_PRIVATE_KEY")`.
A thrown constructor makes every request 500, which is the intended fail-closed
behaviour; also validate in `alchemy.run.ts` so `alchemy deploy` fails first.
Why `RELAY_PRIVATE_KEY` and not the persisted generated key: a generated key is
tied to one DO's storage; a restore or migration would change `self` and
invalidate every signed 13534/8000/8001 clients have cached. With enforcement
off the generated key remains fine. Also compare `RELAY_OWNER_PUBKEY` to the
relay key's pubkey: they must differ (the relay key must not be a human
identity) - refuse otherwise.

## 9. NIP-11 and registry

- New `Nip43Module` (`id: "nip-43"`, `nips: [43]`, `kinds: [8000, 8001, 13534, 28936]`)
  in `src/relay/core/nip/modules/Nip43Module.ts`, exported from
  `modules/index.ts` but **not** in `DefaultModules` (same as `Nip17Module`).
- The DO adds it to the module list only when `enforced && RELAY_PRIVATE_KEY`
  are both set, so `supported_nips` includes 43 exactly then (Buzz rule).
  Concretely in the constructor: `...(enforced ? [Nip43Module] : [])`.
- `self` stays emitted whenever a pubkey exists (already true). Under
  enforcement also set `limitation.restricted_writes = true` (already true) and
  keep `auth_required = true`.
- Update `docs/SUPPORTED_NIPS.md`: add row 43 (sorted between 42 and 44) with
  spec `~/code/nips/43.md`, entry points `Nip43Module.ts`, `DoRelayMembership.ts`,
  note "opt-in; advertised only with `REQUIRE_RELAY_MEMBERSHIP=true` and a
  configured relay key", tests `DoRelayMembership.test.ts`. The doc states
  honestly that kind choices follow Buzz (28936 leave, HTTP invites) rather than
  the draft's 28934/28935.

## 10. Rollout and testing

Rollout
1. Ship with enforcement off. Tables are created, roster is maintained only if
   `RELAY_OWNER_PUBKEY` is set; otherwise the whole feature is inert (no events
   signed, kinds still `relay-only`).
2. Seed members (admin 9030 or invites), verify 13534 content, then flip
   `REQUIRE_RELAY_MEMBERSHIP=true` in a dev stage, then prod.
3. Rollback: unset the flag; the roster persists.
4. Contract: buzz-school 48/48 must pass with the flag off (the default) and
   keep passing; add a CI-free check run (`pnpm run verify`) plus the contract
   run in section below. With the flag on, an authenticated member must pass
   48/48 too (the harness identity is seeded as owner).

Tests (`vite-plus/test`, `node:sqlite` shim as in `DoCountPrivacy.test.ts`,
construct `new NostrRelayDO(state, env)` with a fake `state` supporting
`getWebSockets`, `acceptWebSocket`, `getTags`, `storage.transactionSync`)
- `DoRelayMembership.test.ts`, unit: schema idempotent; owner bootstrap and
  owner-change demotion; add/remove/role permission matrix and every refusal
  string; 13534 shape (`["-"]`, sorted `member` tags, content `""`) and
  replaced on each change; 8000/8001 shape and no `h` tag; leave refusals
  (`delta`, missing `["-"]`, non-member, owner) and success OK string, event not
  stored; client-signed 8000/8001/13534 still `restricted: relay-only kind`.
- Invites: mint bounds (ttl 59 s refused, 31 days refused, max_uses 0 and
  10001 refused), code format `v2.` + 43 chars, DB stores hash only, expired,
  exhausted (`max_uses=1`, two joiners), already_member does not consume,
  rate limit on the 11th attempt in a minute, revoked.
- Enforcement: non-member AUTH gives `OK false restricted: not a relay member`
  and stays unauthenticated; member AUTH succeeds; HTTP 403 body for non-member
  on `/events`, `/query`, `/count`; claim endpoint reachable by a non-member;
  enforcement off leaves everything open; startup throws for each missing env.
- Revocation: remove closes every socket of that pubkey (fake sockets record
  `close(code, reason)`), `ws_auth`/`ws_subs` rows gone, other users untouched;
  simulate hibernation by constructing a second DO instance over the same SQL
  with a removed member's `ws_auth` row and assert `restoreConnections` closes
  and deletes it.
- Group isolation: group host never emits 8000/8001; 44100/44101 still emitted
  for group adds; relay membership removal does not change group member rows.
- Live check: `alchemy dev` on a free port (not 8788, 18788, or 28788; pick
  e.g. 38743 and confirm with `lsof -i :38743`), with `REQUIRE_RELAY_MEMBERSHIP=true`,
  a generated 64-hex `RELAY_PRIVATE_KEY`, and a test `RELAY_OWNER_PUBKEY`.
  Script (Node 24, `ws`): connect, AUTH as non-member (expect refusal), mint an
  invite via NIP-98, claim as the joiner, AUTH again (success), REQ kind 13534,
  remove via 9031 and observe the close. Repeat once with a forced DO restart
  (kill and restart dev with state kept) to exercise the restore path. Run the
  buzz-school contract with the flag off.

## 11. Open questions, with recommendations

1. Invite lifetime and uses. Recommend Buzz defaults: ttl 72 h (60 s to 30 days),
   `max_uses` unlimited by default but the mint UI/CLI should suggest 1. Keep
   claim rate limit at 10/min/pubkey.
2. 13534 readability. Recommend: with enforcement on, any authenticated member
   reads it (Buzz). With enforcement off, restrict reads to owner/admin so a
   public relay does not leak a roster that nobody asked for. Small `canRead`
   rule, no wire change.
3. Removal and open subscriptions. Recommend closing the whole socket
   (section 5) rather than sending `CLOSED` per subscription: it is simpler,
   works across hibernation, and matches Buzz. The user can reconnect and gets
   `restricted: not a relay member` at AUTH.
4. Accept client-signed 8000/8001? Recommend no. Keep them relay-only (today's
   policy). Buzz's behaviour is unclear here and accepting them would let any
   client forge roster history; admin changes go through 9030/9031.
5. Size and phasing. Recommend three PRs:
   - PR 1 (about 400 lines): tables, owner bootstrap, config validation,
     `Nip43Module`, 9030/9031/9032 flows, relay-signed 8000/8001/13534, AUTH and
     bridge enforcement, socket revocation, restore backstop, unit tests,
     SUPPORTED_NIPS row. Enforcement defaults off, so mergeable alone.
   - PR 2 (about 250 lines): invites (mint, claim, rate limit, tests), replacing
     the `handleInviteClaim` stub.
   - PR 3 (about 150 lines): 28936 leave, 13534 read gating, live `alchemy dev`
     verification script and docs.
6. Who may be owner? Recommend a single env-configured owner (Buzz). Demote, do
   not delete, on change. Multi-owner is a non-goal.
7. Should enforcement also gate NIP-11? Recommend no: `GET /info` stays public
   so clients can discover `self`, the AUTH requirement, and supported NIPs.

Decisions the owner should make first: (a) enforce at AUTH only, not per message
(Buzz parity) versus per-message; (b) close whole socket on removal; (c) require
`RELAY_PRIVATE_KEY` as env (not generated) for enforcement; (d) refuse
client-signed 8000/8001; (e) 13534 visible to all authenticated clients when
enforcement is off, or admin-only.
