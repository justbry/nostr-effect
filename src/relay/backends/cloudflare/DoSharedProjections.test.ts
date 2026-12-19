import { DatabaseSync } from "node:sqlite"
import { describe, expect, test } from "vite-plus/test"
import { finalizeEvent, getPublicKey } from "../../../wrappers/pure.js"
import { NostrRelayDO } from "./NostrRelayDO.js"
import type { SqlStorage } from "./DoSqliteStore.js"
import {
  eventIsShared,
  isUnsharedForeign,
  validateSharedGatedEnvelope,
} from "./DoSharedProjections.js"
import type { NostrEvent } from "../../../core/Schema.js"

const PERSONA = 30175
const CATALOG = 30178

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

const makeRelay = () => {
  const state = {
    storage: { sql: makeSql() },
    getTags: (ws: { tags: string[] }) => ws.tags,
    blockConcurrencyWhile: <T>(fn: () => Promise<T>) => fn(),
    getWebSockets: () => [] as WebSocket[],
    acceptWebSocket: () => undefined,
  }
  const env = { DEV_PUBKEY_HEADER: "true", RELAY_PRIVATE_KEY: "11".repeat(32), RELAY_URLS: "ws://relay.test" }
  return new NostrRelayDO(state as never, env as never)
}

const authorSk = new Uint8Array(32).fill(2)
const foreignSk = new Uint8Array(32).fill(3)
const now = () => Math.floor(Date.now() / 1000)

const call = (relay: NostrRelayDO, path: string, sk: Uint8Array, body: unknown) =>
  relay.fetch(
    new Request(`http://relay.test${path}`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-pubkey": getPublicKey(sk) },
      body: JSON.stringify(body),
    })
  )

const publish = async (relay: NostrRelayDO, kind: number, tags: string[][], createdAt = now()) => {
  const event = finalizeEvent({ kind, created_at: createdAt, tags, content: "{}" }, authorSk)
  const res = await call(relay, "/events", authorSk, event)
  const body = (await res.json()) as { accepted: boolean; message: string }
  return { ...body, id: event.id }
}

const query = async (relay: NostrRelayDO, sk: Uint8Array, ...filters: object[]) =>
  (await (await call(relay, "/query", sk, filters)).json()) as NostrEvent[]

const count = async (relay: NostrRelayDO, sk: Uint8Array, filter: object) =>
  ((await (await call(relay, "/count", sk, filter)).json()) as { count: number }).count

const ev = (kind: number, pubkey: string, tags: string[][]) => ({ kind, pubkey, tags }) as unknown as NostrEvent

describe("shared tag predicates", () => {
  test("eventIsShared needs exactly one two-element true tag", () => {
    expect(eventIsShared(ev(PERSONA, "a", [["shared", "true"]]))).toBe(true)
    expect(eventIsShared(ev(PERSONA, "a", []))).toBe(false)
    expect(eventIsShared(ev(PERSONA, "a", [["shared", "true", "extra"]]))).toBe(false)
    expect(eventIsShared(ev(PERSONA, "a", [["shared", "false"]]))).toBe(false)
    expect(eventIsShared(ev(PERSONA, "a", [["shared", "true"], ["shared", "true"]]))).toBe(false)
  })

  test("isUnsharedForeign hides only unshared gated events from other readers", () => {
    const unshared = ev(PERSONA, "author", [["d", "x"]])
    expect(isUnsharedForeign(unshared, "other")).toBe(true)
    expect(isUnsharedForeign(unshared, undefined)).toBe(true)
    expect(isUnsharedForeign(unshared, "author")).toBe(false)
    expect(isUnsharedForeign(ev(CATALOG, "author", [["d", "x"]]), "other")).toBe(true)
    expect(isUnsharedForeign(ev(PERSONA, "author", [["d", "x"], ["shared", "true"]]), "other")).toBe(false)
    expect(isUnsharedForeign(ev(1, "author", []), "other")).toBe(false)
  })
})

describe("validateSharedGatedEnvelope", () => {
  const withTags = (kind: number, tags: string[][]) => validateSharedGatedEnvelope(ev(kind, "a", tags))

  test("other kinds are not inspected", () => {
    expect(withTags(1, [["shared", "false"]])).toBeUndefined()
  })

  test.each([PERSONA, CATALOG])("kind %i refuses malformed shared tags", (kind) => {
    for (const bad of [["shared", "true", "extra"], ["shared", "false"], ["shared", "x"], ["shared"]]) {
      expect(withTags(kind, [["d", "a"], bad])).toMatch(/^invalid: .*shared/)
    }
    expect(withTags(kind, [["d", "a"], ["shared", "true"], ["shared", "true"]])).toMatch(/at most one `shared`/)
    expect(withTags(kind, [["d", "a"], ["shared", "true"]])).toBeUndefined()
  })

  test.each([PERSONA, CATALOG])("kind %i needs exactly one bounded d tag", (kind) => {
    expect(withTags(kind, [])).toMatch(/exactly one `d` tag/)
    expect(withTags(kind, [["d", "a"], ["d", "b"]])).toMatch(/exactly one `d` tag/)
    expect(withTags(kind, [["d"], ["d", "a"]])).toMatch(/exactly one `d` tag/)
    expect(withTags(kind, [["d", ""]])).toMatch(/must not be empty/)
    expect(withTags(kind, [["d"]])).toMatch(/must not be empty/)
    expect(withTags(kind, [["d", "a".repeat(65)]])).toMatch(/too long/)
    expect(withTags(kind, [["d", "a".repeat(64)]])).toBeUndefined()
    expect(withTags(kind, [["d", "a b"]])).toMatch(/whitespace/)
  })

  test("a persona d tag must be a slug, a catalog d tag need not be", () => {
    for (const bad of ["Upper", "_lead", "-lead", "sp@ce", "a.b"]) {
      expect(withTags(PERSONA, [["d", bad]])).toMatch(/^invalid: persona event/)
    }
    expect(withTags(PERSONA, [["d", "my-persona_1"]])).toBeUndefined()
    expect(withTags(CATALOG, [["d", "builtin-team:welcome"]])).toBeUndefined()
    expect(withTags(CATALOG, [["d", "6f1c2b3e-8a4d-4c5e-9f10-123456789abc"]])).toBeUndefined()
  })
})

describe("relay ingest of shared-gated kinds", () => {
  test.each([PERSONA, CATALOG])("kind %i with a three-element shared tag is refused over POST /events", async (kind) => {
    const relay = makeRelay()
    const res = await publish(relay, kind, [["d", "x"], ["shared", "true", "extra"]])
    expect(res.accepted).toBe(false)
    expect(res.message).toMatch(/shared/)
  })

  test("an empty persona d tag is refused", async () => {
    const res = await publish(makeRelay(), PERSONA, [["d", ""]])
    expect(res.accepted).toBe(false)
  })
})

describe("read gate on shared-gated kinds", () => {
  test.each([PERSONA, CATALOG])("kind %i: a foreign reader gets only shared events, over /query and /count", async (kind) => {
    const relay = makeRelay()
    const priv = await publish(relay, kind, [["d", "private-one"]])
    const shared = await publish(relay, kind, [["d", "shared-one"], ["shared", "true"]])
    const author = getPublicKey(authorSk)
    const filter = { kinds: [kind], authors: [author] }

    const foreign = await query(relay, foreignSk, filter)
    expect(foreign.map((e) => e.id)).toEqual([shared.id])
    expect((await query(relay, authorSk, filter)).map((e) => e.id).sort()).toEqual([priv.id, shared.id].sort())
    // `ids` lookups name the event directly and must not bypass the gate.
    expect(await query(relay, foreignSk, { ids: [priv.id] })).toEqual([])
    expect(await count(relay, foreignSk, filter)).toBe(1)
    expect(await count(relay, authorSk, filter)).toBe(2)
  })

  test("a mixed-kind filter hides unshared personas but keeps ordinary notes", async () => {
    const relay = makeRelay()
    await publish(relay, PERSONA, [["d", "hidden"]])
    const note = await publish(relay, 1, [])
    const got = await query(relay, foreignSk, { kinds: [PERSONA, 1], authors: [getPublicKey(authorSk)] })
    expect(got.map((e) => e.id)).toEqual([note.id])
  })

  test("a shared event still shows when newer private ones fill the LIMIT", async () => {
    const relay = makeRelay()
    const t = now()
    for (let i = 0; i < 3; i++) await publish(relay, PERSONA, [["d", `priv-${i}`]], t - i)
    const shared = await publish(relay, PERSONA, [["d", "older-shared"], ["shared", "true"]], t - 10)
    const filter = { kinds: [PERSONA], authors: [getPublicKey(authorSk)], limit: 2 }
    const got = await query(relay, foreignSk, filter)
    expect(got.map((e) => e.id)).toEqual([shared.id])
  })
})
