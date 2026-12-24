import { DatabaseSync } from "node:sqlite"
import { describe, expect, test, vi } from "vite-plus/test"
import { schnorr } from "@noble/curves/secp256k1"
import { sha256 } from "@noble/hashes/sha256"
import { bytesToHex } from "@noble/hashes/utils"
import { finalizeEvent, getPublicKey } from "../../../wrappers/pure.js"
import { NostrRelayDO } from "./NostrRelayDO.js"
import type { SqlStorage } from "./DoSqliteStore.js"
import { BAN_MESSAGE, createBans, evaluateBanEvent, KIND_BAN, KIND_UNBAN } from "./DoBans.js"
import type { MemberRole } from "./DoMembership.js"

const makeSql = (): SqlStorage => {
  const db = new DatabaseSync(":memory:")
  return {
    exec: (query: string, ...params: unknown[]) => {
      const stmt = db.prepare(query)
      const isRead = /^\s*(select|pragma)/i.test(query)
      const rows = isRead ? (stmt.all(...(params as never[])) as never[]) : []
      if (!isRead) stmt.run(...(params as never[]))
      return { toArray: () => rows, one: () => rows[0] ?? null, rowsRead: 0, rowsWritten: 1 } as never
    },
  } as SqlStorage
}

const sk = (n: number) => new Uint8Array(32).fill(n)
const ownerSk = sk(2)
const adminSk = sk(3)
const memberSk = sk(4)
const outsiderSk = sk(5)
const otherAdminSk = sk(6)
const agentSk = sk(8)
const pk = getPublicKey
const now = () => Math.floor(Date.now() / 1000)

// ---------------------------------------------------------------------------
// Store and pure rules
// ---------------------------------------------------------------------------

describe("ban store", () => {
  const A = "aa".repeat(32)
  const B = "bb".repeat(32)
  const mod = "cc".repeat(32)

  test("ban, expiry, unban and the audit trail", () => {
    const bans = createBans(makeSql())
    expect(bans.isBanned(A, 100)).toBe(false)
    bans.ban(A, mod, "spam", undefined, 100)
    bans.ban(B, mod, undefined, 200, 100)
    expect(bans.isBanned(A, 1e12)).toBe(true) // permanent
    expect(bans.isBanned(B, 199)).toBe(true)
    expect(bans.isBanned(B, 200)).toBe(false) // strict, as Buzz's `ban_expires_at > now()`
    expect(bans.get(A, 100)).toMatchObject({ banned: true, reason: "spam", actor: mod, expiresAt: null })
    expect(bans.list(150).map((r) => r.pubkey).sort()).toEqual([A, B])
    expect(bans.list(250).map((r) => r.pubkey)).toEqual([A])
    expect(bans.unban(B, mod, 250)).toBe(false) // an expired ban is not active
    expect(bans.unban(A, mod, 250)).toBe(true)
    expect(bans.unban(A, mod, 251)).toBe(false)
    expect(bans.isBanned(A, 252)).toBe(false)
    expect(bans.get(A, 252)).toMatchObject({ banned: false, reason: null }) // the row stays
  })

  test("a second ban replaces the first", () => {
    const bans = createBans(makeSql())
    bans.ban(A, mod, "one", 500, 100)
    bans.ban(A, mod, "two", undefined, 110)
    expect(bans.get(A, 120)).toMatchObject({ reason: "two", expiresAt: null, banned: true })
  })

  test("survives a restart over the same storage", () => {
    const sql = makeSql()
    createBans(sql).ban(A, mod, undefined, undefined, 100)
    expect(createBans(sql).isBanned(A, 101)).toBe(true)
  })
})

describe("evaluateBanEvent", () => {
  const OWNER = pk(ownerSk)
  const ADMIN = pk(adminSk)
  const OTHER_ADMIN = pk(otherAdminSk)
  const MEMBER = pk(memberSk)
  const OUT = pk(outsiderSk)
  const roles: Record<string, MemberRole> = { [OWNER]: "owner", [ADMIN]: "admin", [OTHER_ADMIN]: "admin", [MEMBER]: "member" }
  const ctx = (extra: { signerBanned?: boolean; nowSec?: number } = {}) => ({
    roleOf: (p: string) => roles[p],
    signerBanned: extra.signerBanned ?? false,
    nowSec: extra.nowSec ?? 1000,
  })
  const event = (kind: number, pubkey: string, tags: string[][], created_at = 1000) => ({ kind, pubkey, created_at, tags })
  const banned = new Set<string>()
  const isBanned = (p: string) => banned.has(p)

  test("other kinds are a no-op", () => {
    expect(evaluateBanEvent(event(1, MEMBER, []), ctx(), isBanned)).toEqual({ ok: true, action: { type: "none" } })
  })

  test("owner and admin ban; members and outsiders may not", () => {
    for (const signer of [OWNER, ADMIN]) {
      expect(evaluateBanEvent(event(KIND_BAN, signer, [["p", OUT]]), ctx(), isBanned)).toEqual({
        ok: true,
        action: { type: "ban", pubkey: OUT, reason: undefined, expiresAt: undefined },
      })
    }
    for (const signer of [MEMBER, OUT]) {
      expect(evaluateBanEvent(event(KIND_BAN, signer, [["p", OUT]]), ctx(), isBanned)).toEqual({
        ok: false,
        reason: "restricted: moderator access required",
      })
    }
  })

  test("an admin cannot ban the owner or a fellow admin; the owner can ban an admin", () => {
    const guard = "restricted: an admin cannot ban or time out a community owner or fellow admin"
    expect(evaluateBanEvent(event(KIND_BAN, ADMIN, [["p", OTHER_ADMIN]]), ctx(), isBanned)).toEqual({ ok: false, reason: guard })
    expect(evaluateBanEvent(event(KIND_BAN, ADMIN, [["p", OWNER]]), ctx(), isBanned)).toEqual({ ok: false, reason: guard })
    expect(evaluateBanEvent(event(KIND_BAN, OWNER, [["p", ADMIN]]), ctx(), isBanned).ok).toBe(true)
    // Differs from Buzz: nobody bans the relay owner, which is configuration here.
    expect(evaluateBanEvent(event(KIND_BAN, OWNER, [["p", OWNER]]), ctx(), isBanned)).toEqual({
      ok: false,
      reason: "invalid: cannot ban the relay owner",
    })
  })

  test("reason, expiration and p tag handling", () => {
    const verdict = evaluateBanEvent(event(KIND_BAN, OWNER, [["p", OUT.toUpperCase()], ["expiration", "2000"], ["reason", "spam"]]), ctx(), isBanned)
    expect(verdict).toEqual({ ok: true, action: { type: "ban", pubkey: OUT, reason: "spam", expiresAt: 2000 } })
    expect(evaluateBanEvent(event(KIND_BAN, OWNER, []), ctx(), isBanned)).toEqual({ ok: false, reason: "invalid: missing or invalid p tag" })
    expect(evaluateBanEvent(event(KIND_BAN, OWNER, [["p", "abc"]]), ctx(), isBanned)).toEqual({ ok: false, reason: "invalid: missing or invalid p tag" })
    expect(evaluateBanEvent(event(KIND_BAN, OWNER, [["p", OUT], ["expiration", "soon"]]), ctx(), isBanned)).toEqual({
      ok: false,
      reason: "invalid: invalid expiration tag: soon",
    })
    // A past expiration is accepted, as in Buzz: the ban is simply already over.
    expect(evaluateBanEvent(event(KIND_BAN, OWNER, [["p", OUT], ["expiration", "5"]]), ctx(), isBanned).ok).toBe(true)
  })

  test("a banned signer is refused first, even to unban", () => {
    banned.add(OUT)
    expect(evaluateBanEvent(event(KIND_UNBAN, ADMIN, [["p", OUT]]), ctx({ signerBanned: true }), isBanned)).toEqual({ ok: false, reason: BAN_MESSAGE })
  })

  test("commands outside 120 seconds of now are refused", () => {
    expect(evaluateBanEvent(event(KIND_BAN, OWNER, [["p", OUT]], 1120), ctx(), isBanned).ok).toBe(true)
    expect(evaluateBanEvent(event(KIND_BAN, OWNER, [["p", OUT]], 880), ctx(), isBanned).ok).toBe(true)
    const stale = evaluateBanEvent(event(KIND_BAN, OWNER, [["p", OUT]], 879), ctx(), isBanned)
    expect(stale.ok).toBe(false)
    expect(stale.ok === false && stale.reason).toContain("invalid: event timestamp out of range")
    expect(evaluateBanEvent(event(KIND_BAN, OWNER, [["p", OUT]], 1121), ctx(), isBanned).ok).toBe(false)
  })

  test("unban needs an active ban", () => {
    banned.clear()
    expect(evaluateBanEvent(event(KIND_UNBAN, OWNER, [["p", OUT]]), ctx(), isBanned)).toEqual({ ok: false, reason: "invalid: member is not banned" })
    banned.add(OUT)
    expect(evaluateBanEvent(event(KIND_UNBAN, ADMIN, [["p", OUT]]), ctx(), isBanned)).toEqual({ ok: true, action: { type: "unban", pubkey: OUT } })
    // Buzz leaves unban unguarded between admins.
    banned.add(OTHER_ADMIN)
    expect(evaluateBanEvent(event(KIND_UNBAN, ADMIN, [["p", OTHER_ADMIN]]), ctx(), isBanned).ok).toBe(true)
  })
})

// ---------------------------------------------------------------------------
// The relay
// ---------------------------------------------------------------------------

interface FakeWs {
  tags: string[]
  sent: unknown[][]
  send: (m: string) => void
  close: ReturnType<typeof vi.fn>
}

const makeRelay = (extra: Record<string, string> = {}, sql: SqlStorage = makeSql(), bucket?: unknown) => {
  const sockets: FakeWs[] = []
  const state = {
    storage: { sql },
    getTags: (ws: { tags: string[] }) => ws.tags,
    blockConcurrencyWhile: <T>(fn: () => Promise<T>) => fn(),
    getWebSockets: (tag?: string) => sockets.filter((w) => tag === undefined || w.tags[0] === tag) as never[],
    acceptWebSocket: () => undefined,
  }
  const env = {
    DEV_PUBKEY_HEADER: "true",
    RELAY_PRIVATE_KEY: "11".repeat(32),
    RELAY_URLS: "ws://relay.test",
    RELAY_OWNER_PUBKEY: pk(ownerSk),
    ...(bucket === undefined ? {} : { MEDIA: bucket }),
    ...extra,
  }
  return { relay: new NostrRelayDO(state as never, env as never), sql, sockets, state, env }
}

const call = (relay: NostrRelayDO, path: string, key: Uint8Array, body: unknown, headers: Record<string, string> = {}) =>
  relay.fetch(
    new Request(`http://relay.test${path}`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-pubkey": pk(key), ...headers },
      body: JSON.stringify(body),
    })
  )

const command = async (relay: NostrRelayDO, signer: Uint8Array, kind: number, tags: string[][], created_at = now()) => {
  const res = await call(relay, "/events", signer, finalizeEvent({ kind, created_at, tags, content: "" }, signer))
  return (await res.json()) as { accepted?: boolean; message?: string }
}
const ban = (relay: NostrRelayDO, signer: Uint8Array, target: Uint8Array, extra: string[][] = []) =>
  command(relay, signer, KIND_BAN, [["p", pk(target)], ...extra])
const unban = (relay: NostrRelayDO, signer: Uint8Array, target: Uint8Array) =>
  command(relay, signer, KIND_UNBAN, [["p", pk(target)]])
const addMember = (relay: NostrRelayDO, signer: Uint8Array, target: Uint8Array, role?: string) =>
  command(relay, signer, 9030, [["p", pk(target)], ...(role ? [["role", role]] : [])])

const ownerTag = (conditions: string, agent: Uint8Array, owner: Uint8Array = ownerSk): string[] => [
  "auth",
  pk(owner),
  conditions,
  bytesToHex(schnorr.sign(sha256(new TextEncoder().encode(`nostr:agent-auth:${pk(agent)}:${conditions}`)), owner)),
]

const connect = async (relay: NostrRelayDO, sockets: FakeWs[], key: Uint8Array, name: string, extraTags: string[][] = []) => {
  // A first host-bound request names the tenant, which NIP-42 needs for the relay URL.
  await call(relay, "/query", ownerSk, { kinds: [0], limit: 1 })
  const ws: FakeWs = { tags: [`conn_${name}`], sent: [], send: (m) => ws.sent.push(JSON.parse(m)), close: vi.fn() }
  sockets.push(ws)
  await relay.webSocketMessage(ws as never, JSON.stringify(["REQ", "probe", { kinds: [0], limit: 1 }]))
  const challenge = ws.sent.find((f) => f[0] === "AUTH")?.[1] as string
  const authEvent = finalizeEvent(
    { kind: 22242, created_at: now(), tags: [["relay", "ws://relay.test"], ["challenge", challenge], ...extraTags], content: "" },
    key
  )
  await relay.webSocketMessage(ws as never, JSON.stringify(["AUTH", authEvent]))
  return { ws, authEventId: authEvent.id }
}

/** A NIP-98 token for `path`, optionally carrying an auth tag on the event. */
const nip98 = (key: Uint8Array, path: string, extraTags: string[][] = []): string =>
  `Nostr ${btoa(
    JSON.stringify(
      finalizeEvent({ kind: 27235, created_at: now(), tags: [["u", `http://relay.test${path}`], ["method", "POST"], ["nonce", crypto.randomUUID()], ...extraTags], content: "" }, key)
    )
  )}`
const callNip98 = (relay: NostrRelayDO, path: string, key: Uint8Array, body: unknown, extraTags: string[][] = [], headers: Record<string, string> = {}) =>
  relay.fetch(
    new Request(`http://relay.test${path}`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: nip98(key, path, extraTags), ...headers },
      body: JSON.stringify(body),
    })
  )

const BANNED_BODY = { error: BAN_MESSAGE }

describe("banning over HTTP, membership off", () => {
  test("the owner bans; the banned key is refused on /events, /query and /count with 403 blocked", async () => {
    const { relay } = makeRelay()
    expect((await call(relay, "/query", outsiderSk, { kinds: [1] })).status).toBe(200)
    expect((await ban(relay, ownerSk, outsiderSk, [["reason", "spam"]])).accepted).toBe(true)
    for (const path of ["/events", "/query", "/count"]) {
      const res = await call(relay, path, outsiderSk, {})
      expect(res.status).toBe(403)
      expect(await res.json()).toEqual(BANNED_BODY)
    }
    expect((await call(relay, "/query", memberSk, { kinds: [1] })).status).toBe(200)
  })

  test("unban restores access; a second unban is refused", async () => {
    const { relay } = makeRelay()
    await ban(relay, ownerSk, outsiderSk)
    expect((await unban(relay, ownerSk, outsiderSk)).accepted).toBe(true)
    expect((await call(relay, "/query", outsiderSk, { kinds: [1] })).status).toBe(200)
    const again = await unban(relay, ownerSk, outsiderSk)
    expect(again).toMatchObject({ accepted: false, message: "invalid: member is not banned" })
  })

  test("a banned key cannot write or issue commands", async () => {
    const { relay } = makeRelay()
    await ban(relay, ownerSk, outsiderSk)
    expect((await call(relay, "/events", outsiderSk, finalizeEvent({ kind: 1, created_at: now(), tags: [], content: "hi" }, outsiderSk))).status).toBe(403)
    expect(await ban(relay, outsiderSk, memberSk)).toEqual(BANNED_BODY)
  })

  test("a timed ban lifts itself", async () => {
    const sql = makeSql()
    const { relay } = makeRelay({}, sql)
    expect((await ban(relay, ownerSk, outsiderSk, [["expiration", String(now() + 3600)]])).accepted).toBe(true)
    expect((await call(relay, "/query", outsiderSk, { kinds: [1] })).status).toBe(403)
    sql.exec("UPDATE community_bans SET expires_at = ?", now() - 1)
    expect((await call(relay, "/query", outsiderSk, { kinds: [1] })).status).toBe(200)
  })

  test("who may ban whom", async () => {
    const { relay } = makeRelay({ REQUIRE_RELAY_MEMBERSHIP: "true" })
    await addMember(relay, ownerSk, adminSk, "admin")
    await addMember(relay, ownerSk, otherAdminSk, "admin")
    await addMember(relay, ownerSk, memberSk)
    expect(await ban(relay, memberSk, outsiderSk)).toMatchObject({ accepted: false, message: "restricted: moderator access required" })
    expect(await ban(relay, adminSk, otherAdminSk)).toMatchObject({
      accepted: false,
      message: "restricted: an admin cannot ban or time out a community owner or fellow admin",
    })
    expect(await ban(relay, adminSk, ownerSk)).toMatchObject({ accepted: false })
    expect((await ban(relay, adminSk, outsiderSk)).accepted).toBe(true)
    expect((await ban(relay, ownerSk, otherAdminSk)).accepted).toBe(true)
    // The banned admin can no longer act, not even to lift its own ban.
    const blocked = await call(relay, "/events", otherAdminSk, finalizeEvent({ kind: KIND_UNBAN, created_at: now(), tags: [["p", pk(otherAdminSk)]], content: "" }, otherAdminSk))
    expect(blocked.status).toBe(403)
    expect(await blocked.json()).toEqual(BANNED_BODY)
    expect((await unban(relay, ownerSk, otherAdminSk)).accepted).toBe(true)
  })

  test("with no owner configured nobody holds moderator authority", async () => {
    const { relay } = makeRelay({ RELAY_OWNER_PUBKEY: "" })
    expect(await ban(relay, memberSk, outsiderSk)).toMatchObject({ accepted: false, message: "restricted: moderator access required" })
  })

  test("a stale command is refused", async () => {
    const { relay } = makeRelay()
    const res = await command(relay, ownerSk, KIND_BAN, [["p", pk(outsiderSk)]], now() - 500)
    expect(res.accepted).toBe(false)
    expect(res.message).toContain("invalid: event timestamp out of range")
  })

  test("the commands are private to the moderator who signed them", async () => {
    const { relay } = makeRelay({ REQUIRE_RELAY_MEMBERSHIP: "true" })
    await addMember(relay, ownerSk, memberSk)
    await ban(relay, ownerSk, outsiderSk, [["reason", "private note"]])
    expect(await (await call(relay, "/query", memberSk, { kinds: [KIND_BAN, KIND_UNBAN] })).json()).toEqual([])
    const own = (await (await call(relay, "/query", ownerSk, { kinds: [KIND_BAN] })).json()) as unknown[]
    expect(own).toHaveLength(1)
  })
})

describe("banning with membership on", () => {
  test("a banned member gets the ban message; a banned non-member still gets the membership refusal", async () => {
    const { relay } = makeRelay({ REQUIRE_RELAY_MEMBERSHIP: "true" })
    await addMember(relay, ownerSk, memberSk)
    await ban(relay, ownerSk, memberSk)
    await ban(relay, ownerSk, outsiderSk)
    const member = await call(relay, "/query", memberSk, { kinds: [1] })
    expect(member.status).toBe(403)
    expect(await member.json()).toEqual(BANNED_BODY)
    const outsider = await call(relay, "/query", outsiderSk, { kinds: [1] })
    expect(outsider.status).toBe(403)
    expect(await outsider.json()).toMatchObject({ error: "relay_membership_required" })
    await unban(relay, ownerSk, memberSk)
    expect((await call(relay, "/query", memberSk, { kinds: [1] })).status).toBe(200)
  })
})

describe("banning and invites", () => {
  test("a banned key can neither claim nor mint an invite; unban lets the claim through", async () => {
    const { relay } = makeRelay({ REQUIRE_RELAY_MEMBERSHIP: "true" })
    const minted = await callNip98(relay, "/api/invites", ownerSk, {})
    expect(minted.status).toBe(200)
    const { code } = (await minted.json()) as { code: string }
    await ban(relay, ownerSk, outsiderSk)
    const refused = await callNip98(relay, "/api/invites/claim", outsiderSk, { code })
    expect(refused.status).toBe(403)
    expect(await refused.json()).toEqual(BANNED_BODY)
    await unban(relay, ownerSk, outsiderSk)
    const joined = await callNip98(relay, "/api/invites/claim", outsiderSk, { code })
    expect(joined.status).toBe(200)
    expect(await joined.json()).toMatchObject({ status: "joined" })
    await ban(relay, ownerSk, outsiderSk)
    expect((await callNip98(relay, "/api/invites", outsiderSk, {})).status).toBe(403)
  })
})

describe("banning over WebSocket", () => {
  test("AUTH from a banned key is refused with the ban message", async () => {
    const { relay, sockets } = makeRelay()
    await ban(relay, ownerSk, outsiderSk)
    const bad = await connect(relay, sockets, outsiderSk, "bad")
    expect(bad.ws.sent).toContainEqual(["OK", bad.authEventId, false, BAN_MESSAGE])
    const good = await connect(relay, sockets, memberSk, "good")
    expect(good.ws.sent).toContainEqual(["OK", good.authEventId, true, ""])
  })

  test("a ban closes the target's live sockets and refuses its next frames", async () => {
    const { relay, sockets, sql } = makeRelay()
    const a = await connect(relay, sockets, outsiderSk, "a")
    const b = await connect(relay, sockets, outsiderSk, "b")
    const keep = await connect(relay, sockets, memberSk, "keep")
    await ban(relay, ownerSk, outsiderSk)
    expect(a.ws.close).toHaveBeenCalledWith(1008, BAN_MESSAGE)
    expect(b.ws.close).toHaveBeenCalledWith(1008, BAN_MESSAGE)
    expect(keep.ws.close).not.toHaveBeenCalled()
    const rows = sql.exec("SELECT pubkey FROM ws_auth").toArray() as Array<{ pubkey: string }>
    expect(rows.map((r) => r.pubkey)).toEqual([pk(memberSk)])
  })

  test("a socket that missed the close is still refused on EVENT, REQ and COUNT", async () => {
    const { relay, sockets, sql } = makeRelay()
    const c = await connect(relay, sockets, outsiderSk, "c")
    // The ban lands without the live disconnect (a wake, a race): only the row exists.
    sql.exec("INSERT INTO community_bans (pubkey, banned, actor, updated_at) VALUES (?, 1, ?, ?)", pk(outsiderSk), pk(ownerSk), now())
    const note = finalizeEvent({ kind: 1, created_at: now(), tags: [], content: "x" }, outsiderSk)
    c.ws.sent.length = 0
    await relay.webSocketMessage(c.ws as never, JSON.stringify(["EVENT", note]))
    await relay.webSocketMessage(c.ws as never, JSON.stringify(["REQ", "s1", { kinds: [1] }]))
    await relay.webSocketMessage(c.ws as never, JSON.stringify(["COUNT", "s2", { kinds: [1] }]))
    expect(c.ws.sent).toEqual([
      ["OK", note.id, false, BAN_MESSAGE],
      ["CLOSED", "s1", BAN_MESSAGE],
      ["CLOSED", "s2", BAN_MESSAGE],
    ])
  })

  test("a ban command over WebSocket works and is stored once", async () => {
    const { relay, sockets } = makeRelay()
    const o = await connect(relay, sockets, ownerSk, "o")
    const cmd = finalizeEvent({ kind: KIND_BAN, created_at: now(), tags: [["p", pk(outsiderSk)]], content: "" }, ownerSk)
    o.ws.sent.length = 0
    await relay.webSocketMessage(o.ws as never, JSON.stringify(["EVENT", cmd]))
    expect(o.ws.sent).toContainEqual(["OK", cmd.id, true, ""])
    expect(relay.admission(pk(outsiderSk))).toMatchObject({ ok: false, reason: "banned" })
    // A replay inside the window is a duplicate and changes nothing.
    await relay.webSocketMessage(o.ws as never, JSON.stringify(["EVENT", finalizeEvent({ kind: KIND_UNBAN, created_at: now(), tags: [["p", pk(outsiderSk)]], content: "" }, ownerSk)]))
    o.ws.sent.length = 0
    await relay.webSocketMessage(o.ws as never, JSON.stringify(["EVENT", cmd]))
    expect(relay.admission(pk(outsiderSk)).ok).toBe(true)
  })

  test("a wake closes restored sockets of banned keys", async () => {
    const sql = makeSql()
    const first = makeRelay({}, sql)
    const m = await connect(first.relay, first.sockets, memberSk, "m")
    const o = await connect(first.relay, first.sockets, ownerSk, "o")
    sql.exec("INSERT INTO community_bans (pubkey, banned, actor, updated_at) VALUES (?, 1, ?, ?)", pk(memberSk), pk(ownerSk), now())
    const survivors = [m.ws, o.ws]
    const state = {
      storage: { sql },
      getTags: (ws: { tags: string[] }) => ws.tags,
      blockConcurrencyWhile: <T>(fn: () => Promise<T>) => fn(),
      getWebSockets: (tag?: string) => survivors.filter((w) => tag === undefined || w.tags[0] === tag) as never[],
      acceptWebSocket: () => undefined,
    }
    new NostrRelayDO(state as never, { DEV_PUBKEY_HEADER: "true", RELAY_PRIVATE_KEY: "11".repeat(32), RELAY_OWNER_PUBKEY: pk(ownerSk) } as never)
    await new Promise((r) => setTimeout(r, 20))
    expect(m.ws.close).toHaveBeenCalledWith(1008, BAN_MESSAGE)
    expect(o.ws.close).not.toHaveBeenCalled()
  })
})

describe("media", () => {
  const HOST = "relay.test"
  const sha = "a".repeat(64)
  const bucket = { list: async () => ({ objects: [] }), head: async () => null, get: async () => null, put: async () => null, delete: async () => undefined }
  const proof = (key: Uint8Array) =>
    `Nostr ${btoa(
      JSON.stringify(
        finalizeEvent(
          { kind: 24242, created_at: now(), content: "Get", tags: [["t", "get"], ["x", sha], ["expiration", String(now() + 55)], ["server", HOST]] },
          key
        )
      )
    )}`
  const get = (relay: NostrRelayDO, key: Uint8Array) =>
    relay.fetch(new Request(`http://${HOST}/media/${sha}`, { method: "GET", headers: { authorization: proof(key) } }))

  test("a banned key gets the same 403 a non-member gets", async () => {
    // The object serves media only under the rollback switch; DoMediaAuthorize.test.ts covers the Worker path.
    const { relay } = makeRelay({ MEDIA_VIA_OBJECT: "true" }, makeSql(), bucket)
    expect((await get(relay, outsiderSk)).status).toBe(404)
    await ban(relay, ownerSk, outsiderSk)
    const res = await get(relay, outsiderSk)
    expect(res.status).toBe(403)
    expect(await res.json()).toEqual({ error: "relay membership required" })
    await unban(relay, ownerSk, outsiderSk)
    expect((await get(relay, outsiderSk)).status).toBe(404)
  })
})

describe("NIP-OA", () => {
  test("a ban on the owner binds an agent that presents the owner's tag over NIP-98", async () => {
    const { relay } = makeRelay()
    const tag = ownerTag("", agentSk, outsiderSk)
    expect((await callNip98(relay, "/query", agentSk, { kinds: [1] }, [tag])).status).toBe(200)
    await ban(relay, ownerSk, outsiderSk)
    const viaEventTag = await callNip98(relay, "/query", agentSk, { kinds: [1] }, [tag])
    expect(viaEventTag.status).toBe(403)
    expect(await viaEventTag.json()).toEqual(BANNED_BODY)
    const viaHeader = await callNip98(relay, "/query", agentSk, { kinds: [1] }, [], { "x-auth-tag": JSON.stringify(tag) })
    expect(viaHeader.status).toBe(403)
    // No credential and no stored link: the agent key alone is not banned.
    expect((await callNip98(relay, "/query", agentSk, { kinds: [1] })).status).toBe(200)
  })

  test("a tag whose time window the NIP-98 event misses is no credential", async () => {
    const { relay } = makeRelay()
    await ban(relay, ownerSk, outsiderSk)
    const expired = ownerTag(`created_at<${now() - 10}`, agentSk, outsiderSk)
    expect((await callNip98(relay, "/query", agentSk, { kinds: [1] }, [expired])).status).toBe(200)
  })

  test("an agent that attested the owner on AUTH stays bound to it without a tag", async () => {
    const { relay, sockets } = makeRelay()
    const a = await connect(relay, sockets, agentSk, "agent", [ownerTag("", agentSk, outsiderSk)])
    expect(a.ws.sent).toContainEqual(["OK", a.authEventId, true, ""])
    await ban(relay, ownerSk, outsiderSk)
    expect(a.ws.close).toHaveBeenCalledWith(1008, BAN_MESSAGE) // the owner's ban closes the agent's socket
    expect((await call(relay, "/query", agentSk, { kinds: [1] })).status).toBe(403) // the stored link needs no tag
    const again = await connect(relay, sockets, agentSk, "agent2")
    expect(again.ws.sent).toContainEqual(["OK", again.authEventId, false, BAN_MESSAGE])
    await unban(relay, ownerSk, outsiderSk)
    expect((await call(relay, "/query", agentSk, { kinds: [1] })).status).toBe(200)
  })

  test("membership through the owner is off by default", async () => {
    const { relay } = makeRelay({ REQUIRE_RELAY_MEMBERSHIP: "true" })
    await addMember(relay, ownerSk, memberSk)
    const tag = ownerTag("", agentSk, memberSk)
    expect((await callNip98(relay, "/query", agentSk, { kinds: [1] }, [tag])).status).toBe(403)
    expect(relay.admission(pk(agentSk), { tag, createdAt: now() })).toMatchObject({ ok: false, reason: "relay_membership_required" })
  })

  test("ALLOW_NIP_OA_AUTH admits an agent whose owner is a member, and a ban on the owner still binds it", async () => {
    const { relay, sockets } = makeRelay({ REQUIRE_RELAY_MEMBERSHIP: "true", ALLOW_NIP_OA_AUTH: "true" })
    await addMember(relay, ownerSk, memberSk)
    const tag = ownerTag("", agentSk, memberSk)
    expect(relay.admission(pk(agentSk), { tag, createdAt: now() })).toEqual({ ok: true, via: "owner", owner: pk(memberSk) })
    expect((await callNip98(relay, "/query", agentSk, { kinds: [1] }, [tag])).status).toBe(200)
    expect((await callNip98(relay, "/query", agentSk, { kinds: [1] }, [], { "x-auth-tag": JSON.stringify(tag) })).status).toBe(200)
    // An owner who is not a member does not vouch.
    expect((await callNip98(relay, "/query", agentSk, { kinds: [1] }, [ownerTag("", agentSk, outsiderSk)])).status).toBe(403)
    const a = await connect(relay, sockets, agentSk, "agent", [tag])
    expect(a.ws.sent).toContainEqual(["OK", a.authEventId, true, ""])
    // Removing the owner removes the agent that came in through it.
    await command(relay, ownerSk, 9031, [["p", pk(memberSk)]])
    expect(a.ws.close).toHaveBeenCalledWith(1008, "restricted: you were removed from this relay")
    expect((await callNip98(relay, "/query", agentSk, { kinds: [1] }, [tag])).status).toBe(403)
    await command(relay, ownerSk, 9030, [["p", pk(memberSk)]], now() + 1)
    await ban(relay, ownerSk, memberSk)
    const banned = await callNip98(relay, "/query", agentSk, { kinds: [1] }, [tag])
    expect(banned.status).toBe(403)
    expect(await banned.json()).toEqual(BANNED_BODY)
  })

  test("a wake keeps a virtual member's socket while the owner stays a member", async () => {
    const sql = makeSql()
    const first = makeRelay({ REQUIRE_RELAY_MEMBERSHIP: "true", ALLOW_NIP_OA_AUTH: "true" }, sql)
    await addMember(first.relay, ownerSk, memberSk)
    const agent = await connect(first.relay, first.sockets, agentSk, "agent", [ownerTag("", agentSk, memberSk)])
    const wake = (env: Record<string, string>) => {
      const state = {
        storage: { sql },
        getTags: (ws: { tags: string[] }) => ws.tags,
        blockConcurrencyWhile: <T>(fn: () => Promise<T>) => fn(),
        getWebSockets: (tag?: string) => [agent.ws].filter((w) => tag === undefined || w.tags[0] === tag) as never[],
        acceptWebSocket: () => undefined,
      }
      new NostrRelayDO(state as never, { DEV_PUBKEY_HEADER: "true", RELAY_PRIVATE_KEY: "11".repeat(32), RELAY_OWNER_PUBKEY: pk(ownerSk), REQUIRE_RELAY_MEMBERSHIP: "true", ...env } as never)
    }
    wake({ ALLOW_NIP_OA_AUTH: "true" })
    await new Promise((r) => setTimeout(r, 20))
    expect(agent.ws.close).not.toHaveBeenCalled()
    wake({}) // the flag is off after a redeploy: the agent is no member
    await new Promise((r) => setTimeout(r, 20))
    expect(agent.ws.close).toHaveBeenCalledWith(1008, "restricted: you were removed from this relay")
  })
})

describe("admission", () => {
  test("open relay, member, banned", async () => {
    const open = makeRelay()
    expect(open.relay.admission(pk(outsiderSk))).toEqual({ ok: true, via: "open" })
    await ban(open.relay, ownerSk, outsiderSk)
    expect(open.relay.admission(pk(outsiderSk))).toEqual({ ok: false, reason: "banned", message: BAN_MESSAGE })
    const closed = makeRelay({ REQUIRE_RELAY_MEMBERSHIP: "true" })
    expect(closed.relay.admission(pk(ownerSk))).toEqual({ ok: true, via: "member" })
    expect(closed.relay.admission(pk(outsiderSk))).toMatchObject({ ok: false, reason: "relay_membership_required" })
  })
})
