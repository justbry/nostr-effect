import { DatabaseSync } from "node:sqlite"
import { describe, expect, test, vi } from "vite-plus/test"
import { finalizeEvent, getPublicKey } from "../../../wrappers/pure.js"
import { NostrRelayDO } from "./NostrRelayDO.js"
import type { SqlStorage } from "./DoSqliteStore.js"
import { createMembership, evaluateAdminEvent } from "./DoMembership.js"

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
const pk = getPublicKey
const now = () => Math.floor(Date.now() / 1000)

interface FakeWs {
  tags: string[]
  sent: unknown[][]
  send: (m: string) => void
  close: ReturnType<typeof vi.fn>
}

const makeRelay = (extra: Record<string, string> = {}, sql: SqlStorage = makeSql()) => {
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
    REQUIRE_RELAY_MEMBERSHIP: "true",
    RELAY_OWNER_PUBKEY: pk(ownerSk),
    ...extra,
  }
  return { relay: new NostrRelayDO(state as never, env as never), sql, sockets }
}

const call = (relay: NostrRelayDO, path: string, key: Uint8Array, body: unknown) =>
  relay.fetch(
    new Request(`http://relay.test${path}`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-pubkey": pk(key) },
      body: JSON.stringify(body),
    })
  )

const admin = async (relay: NostrRelayDO, signer: Uint8Array, kind: number, tags: string[][]) => {
  const res = await call(relay, "/events", signer, finalizeEvent({ kind, created_at: now(), tags, content: "" }, signer))
  return (await res.json()) as { accepted?: boolean; message?: string }
}
const add = (relay: NostrRelayDO, signer: Uint8Array, target: Uint8Array, role?: string) =>
  admin(relay, signer, 9030, [["p", pk(target)], ...(role ? [["role", role]] : [])])
const remove = (relay: NostrRelayDO, signer: Uint8Array, target: Uint8Array) =>
  admin(relay, signer, 9031, [["p", pk(target)]])

const connect = async (relay: NostrRelayDO, sockets: FakeWs[], key: Uint8Array, name: string) => {
  const ws: FakeWs = { tags: [`conn_${name}`], sent: [], send: (m) => ws.sent.push(JSON.parse(m)), close: vi.fn() }
  sockets.push(ws)
  await relay.webSocketMessage(ws as never, JSON.stringify(["REQ", "probe", { kinds: [0], limit: 1 }]))
  const challenge = ws.sent.find((f) => f[0] === "AUTH")?.[1] as string
  const authEvent = finalizeEvent(
    { kind: 22242, created_at: now(), tags: [["relay", "ws://relay.test"], ["challenge", challenge]], content: "" },
    key
  )
  await relay.webSocketMessage(ws as never, JSON.stringify(["AUTH", authEvent]))
  return { ws, authEventId: authEvent.id }
}

describe("evaluateAdminEvent", () => {
  const roles: Record<string, "owner" | "admin" | "member"> = {
    [pk(ownerSk)]: "owner",
    [pk(adminSk)]: "admin",
    [pk(memberSk)]: "member",
  }
  const roleOf = (p: string) => roles[p]
  const ev = (signer: Uint8Array, kind: number, tags: string[][]) => ({ kind, pubkey: pk(signer), tags })

  test("owner adds admin, admin adds only member", () => {
    expect(evaluateAdminEvent(ev(ownerSk, 9030, [["p", pk(outsiderSk)], ["role", "admin"]]), roleOf)).toEqual({
      ok: true,
      action: { type: "add", pubkey: pk(outsiderSk), role: "admin" },
    })
    expect(evaluateAdminEvent(ev(adminSk, 9030, [["p", pk(outsiderSk)], ["role", "admin"]]), roleOf)).toEqual({
      ok: false,
      reason: "restricted: only the owner may grant admin",
    })
    expect(evaluateAdminEvent(ev(adminSk, 9030, [["p", pk(outsiderSk)]]), roleOf)).toEqual({
      ok: true,
      action: { type: "add", pubkey: pk(outsiderSk), role: "member" },
    })
  })

  test("members and outsiders cannot manage", () => {
    for (const s of [memberSk, outsiderSk]) {
      expect(evaluateAdminEvent(ev(s, 9030, [["p", pk(outsiderSk)]]), roleOf)).toEqual({
        ok: false,
        reason: "restricted: only owners/admins may manage relay members",
      })
    }
  })

  test("role owner refused, existing member idempotent", () => {
    expect(evaluateAdminEvent(ev(ownerSk, 9030, [["p", pk(outsiderSk)], ["role", "owner"]]), roleOf)).toEqual({
      ok: false,
      reason: "invalid: role owner cannot be granted",
    })
    expect(evaluateAdminEvent(ev(ownerSk, 9030, [["p", pk(memberSk)], ["role", "admin"]]), roleOf)).toEqual({
      ok: true,
      action: { type: "none" },
    })
  })

  test("removal rules", () => {
    expect(evaluateAdminEvent(ev(adminSk, 9031, [["p", pk(ownerSk)]]), roleOf)).toEqual({
      ok: false,
      reason: "invalid: cannot remove the relay owner",
    })
    expect(evaluateAdminEvent(ev(adminSk, 9031, [["p", pk(adminSk)]]), roleOf)).toEqual({
      ok: false,
      reason: "invalid: cannot remove yourself",
    })
    expect(evaluateAdminEvent(ev(adminSk, 9031, [["p", pk(memberSk)]]), roleOf)).toEqual({
      ok: true,
      action: { type: "remove", pubkey: pk(memberSk) },
    })
    expect(evaluateAdminEvent(ev(ownerSk, 9031, [["p", pk(adminSk)]]), roleOf).ok).toBe(true)
    expect(evaluateAdminEvent(ev(adminSk, 9031, [["p", pk(sk(9))]]), roleOf)).toEqual({
      ok: true,
      action: { type: "none" },
    })
  })
})

describe("createMembership", () => {
  test("owner is always a member; add/remove/list", () => {
    const m = createMembership(makeSql(), { ownerPubkey: pk(ownerSk), enforced: true })
    expect(m.roleOf(pk(ownerSk))).toBe("owner")
    m.add(pk(memberSk), "member")
    expect(m.isMember(pk(memberSk))).toBe(true)
    expect(m.list().map((r) => r.role)).toEqual(["owner", "member"])
    m.remove(pk(memberSk))
    expect(m.isMember(pk(memberSk))).toBe(false)
  })

  test("startup throws when enforced without a valid owner", () => {
    expect(() => createMembership(makeSql(), { enforced: true })).toThrow(/RELAY_OWNER_PUBKEY/)
    expect(() => createMembership(makeSql(), { ownerPubkey: "nothex", enforced: true })).toThrow()
    expect(() => makeRelay({ RELAY_OWNER_PUBKEY: "" })).toThrow(/RELAY_OWNER_PUBKEY/)
    expect(() => makeRelay({ REQUIRE_RELAY_MEMBERSHIP: "false", RELAY_OWNER_PUBKEY: "" })).not.toThrow()
  })
})

describe("enforcement on", () => {
  test("9030/9031 over HTTP apply to the roster", async () => {
    const { relay } = makeRelay()
    expect((await add(relay, ownerSk, adminSk, "admin")).accepted).toBe(true)
    expect((await add(relay, adminSk, memberSk)).accepted).toBe(true)
    const refused = await add(relay, memberSk, outsiderSk)
    expect(refused.accepted).toBe(false)
    expect(refused.message).toBe("restricted: only owners/admins may manage relay members")
    expect((await add(relay, adminSk, outsiderSk, "admin")).message).toBe("restricted: only the owner may grant admin")
    expect((await remove(relay, adminSk, ownerSk)).message).toBe("invalid: cannot remove the relay owner")
    expect((await remove(relay, adminSk, adminSk)).message).toBe("invalid: cannot remove yourself")
    expect((await remove(relay, adminSk, memberSk)).accepted).toBe(true)
  })

  test("AUTH: non-member refused, member allowed", async () => {
    const { relay, sockets } = makeRelay()
    await add(relay, ownerSk, memberSk)
    const bad = await connect(relay, sockets, outsiderSk, "out")
    expect(bad.ws.sent).toContainEqual(["OK", bad.authEventId, false, "restricted: not a relay member"])
    await relay.webSocketMessage(bad.ws as never, JSON.stringify(["REQ", "s", { kinds: [1] }]))
    expect(bad.ws.sent.some((f) => f[0] === "CLOSED" && String(f[2]).startsWith("auth-required"))).toBe(true)
    const good = await connect(relay, sockets, memberSk, "mem")
    expect(good.ws.sent).toContainEqual(["OK", good.authEventId, true, ""])
  })

  test("HTTP /query: 403 for non-member, 200 for member", async () => {
    const { relay } = makeRelay()
    await add(relay, ownerSk, memberSk)
    for (const path of ["/events", "/query", "/count"]) {
      const res = await call(relay, path, outsiderSk, {})
      expect(res.status).toBe(403)
      expect(await res.json()).toEqual({
        error: "relay_membership_required",
        message: "You must be a relay member to access this relay",
      })
    }
    expect((await call(relay, "/query", memberSk, { kinds: [1] })).status).toBe(200)
    expect((await call(relay, "/query", ownerSk, { kinds: [1] })).status).toBe(200)
  })

  test("removal closes the removed member's sockets and rows", async () => {
    const { relay, sockets, sql } = makeRelay()
    await add(relay, ownerSk, memberSk)
    const m1 = await connect(relay, sockets, memberSk, "m1")
    const m2 = await connect(relay, sockets, memberSk, "m2")
    const owner = await connect(relay, sockets, ownerSk, "own")
    await remove(relay, ownerSk, memberSk)
    expect(m1.ws.close).toHaveBeenCalledWith(1008, "restricted: you were removed from this relay")
    expect(m2.ws.close).toHaveBeenCalledWith(1008, "restricted: you were removed from this relay")
    expect(owner.ws.close).not.toHaveBeenCalled()
    const rows = sql.exec("SELECT pubkey FROM ws_auth").toArray() as Array<{ pubkey: string }>
    expect(rows.map((r) => r.pubkey)).toEqual([pk(ownerSk)])
  })

  test("a wake closes restored sockets of non-members", async () => {
    const sql = makeSql()
    const first = makeRelay({}, sql)
    await add(first.relay, ownerSk, memberSk)
    const m = await connect(first.relay, first.sockets, memberSk, "m")
    const o = await connect(first.relay, first.sockets, ownerSk, "o")
    sql.exec("DELETE FROM relay_members WHERE pubkey = ?", pk(memberSk))
    // A new instance over the same storage and surviving sockets is a wake.
    const survivors = [m.ws, o.ws]
    const state = {
      storage: { sql },
      getTags: (ws: { tags: string[] }) => ws.tags,
      blockConcurrencyWhile: <T>(fn: () => Promise<T>) => fn(),
      getWebSockets: (tag?: string) => survivors.filter((w) => tag === undefined || w.tags[0] === tag) as never[],
      acceptWebSocket: () => undefined,
    }
    const env = {
      DEV_PUBKEY_HEADER: "true",
      RELAY_PRIVATE_KEY: "11".repeat(32),
      REQUIRE_RELAY_MEMBERSHIP: "true",
      RELAY_OWNER_PUBKEY: pk(ownerSk),
    }
    new NostrRelayDO(state as never, env as never)
    await new Promise((r) => setTimeout(r, 20))
    expect(m.ws.close).toHaveBeenCalledWith(1008, "restricted: you were removed from this relay")
    expect(o.ws.close).not.toHaveBeenCalled()
  })
})

describe("enforcement off", () => {
  test("a 9030 from a random key is accepted and the roster stays empty", async () => {
    const { relay, sql } = makeRelay({ REQUIRE_RELAY_MEMBERSHIP: "false" })
    expect((await add(relay, outsiderSk, memberSk)).accepted).toBe(true)
    expect(sql.exec("SELECT * FROM relay_members").toArray()).toEqual([])
    expect((await call(relay, "/query", outsiderSk, { kinds: [9030] })).status).toBe(200)
  })

  test("works with no owner configured", async () => {
    const { relay } = makeRelay({ REQUIRE_RELAY_MEMBERSHIP: "", RELAY_OWNER_PUBKEY: "" })
    expect((await call(relay, "/query", outsiderSk, { kinds: [1] })).status).toBe(200)
  })
})
