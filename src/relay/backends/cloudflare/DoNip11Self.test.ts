import { DatabaseSync } from "node:sqlite"
import { describe, expect, test } from "vite-plus/test"
import { NostrRelayDO } from "./NostrRelayDO.js"
import type { SqlStorage } from "./DoSqliteStore.js"
import { UNMAPPED_HEADER } from "./Tenant.js"
import worker from "./worker.js"

// node:sqlite behind the Durable Object SqlStorage surface the relay uses.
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

const makeRelay = (env: Record<string, string> = {}) => {
  const state = {
    storage: { sql: makeSql() },
    getTags: (ws: { tags: string[] }) => ws.tags,
    blockConcurrencyWhile: <T>(fn: () => Promise<T>) => fn(),
    getWebSockets: () => [] as WebSocket[],
    acceptWebSocket: () => undefined,
  }
  return new NostrRelayDO(state as never, { RELAY_PRIVATE_KEY: "11".repeat(32), ...env } as never)
}

const info = async (relay: NostrRelayDO, headers: Record<string, string> = {}) =>
  (await relay.fetch(new Request("http://relay.test/info", { headers }))).json() as Promise<{
    pubkey?: string
    self?: string
  }>

describe("NIP-11 self", () => {
  test("a mapped tenant advertises its own key as pubkey and self", async () => {
    const doc = await info(makeRelay())
    expect(doc.self).toMatch(/^[0-9a-f]{64}$/)
    expect(doc.pubkey).toBe(doc.self)
  })

  test("the shared unmapped document carries no tenant key", async () => {
    const doc = await info(makeRelay(), { [UNMAPPED_HEADER]: "1" })
    expect(doc.self).toBeUndefined()
    expect(doc.pubkey).toBeUndefined()
  })

  test("an operator-set RELAY_PUBKEY is advertised on every host", async () => {
    const operator = "ab".repeat(32)
    const relay = makeRelay({ RELAY_PUBKEY: operator })
    expect((await info(relay)).self).toBe(operator)
    expect((await info(relay, { [UNMAPPED_HEADER]: "1" })).self).toBe(operator)
  })
})

describe("worker unmapped marker", () => {
  const seen: Request[] = []
  const env = {
    ALLOWED_HOSTS: "tenant.example",
    NOSTR_RELAY: {
      idFromName: (name: string) => name,
      get: () => ({
        fetch: async (request: Request) => {
          seen.push(request)
          return new Response("ok")
        },
      }),
    },
  }
  const nip11 = (host: string, extra: Record<string, string> = {}) =>
    new Request(`http://${host}/`, { headers: { accept: "application/nostr+json", ...extra } })

  test("an unmapped host is marked, a mapped host is not", async () => {
    seen.length = 0
    await worker.fetch(nip11("other.example"), env as never)
    await worker.fetch(nip11("tenant.example"), env as never)
    expect(seen[0]?.headers.get(UNMAPPED_HEADER)).toBe("1")
    expect(seen[1]?.headers.has(UNMAPPED_HEADER)).toBe(false)
  })

  test("a client-sent marker is stripped on a mapped host", async () => {
    seen.length = 0
    await worker.fetch(nip11("tenant.example", { [UNMAPPED_HEADER]: "1" }), env as never)
    expect(seen[0]?.headers.has(UNMAPPED_HEADER)).toBe(false)
  })
})
