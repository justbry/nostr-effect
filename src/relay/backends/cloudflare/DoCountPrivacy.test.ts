import { DatabaseSync } from "node:sqlite"
import { describe, expect, test } from "vite-plus/test"
import { finalizeEvent, getPublicKey } from "../../../wrappers/pure.js"
import { NostrRelayDO } from "./NostrRelayDO.js"
import type { SqlStorage } from "./DoSqliteStore.js"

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

const makeRelay = () => {
  const sql = makeSql()
  const state = {
    storage: { sql },
    getTags: (ws: { tags: string[] }) => ws.tags,
    blockConcurrencyWhile: <T>(fn: () => Promise<T>) => fn(),
    getWebSockets: () => [] as WebSocket[],
    acceptWebSocket: () => undefined,
  }
  const env = { DEV_PUBKEY_HEADER: "true", RELAY_PRIVATE_KEY: "11".repeat(32), RELAY_URLS: "ws://relay.test" }
  return { relay: new NostrRelayDO(state as never, env as never), sql }
}

const ownerSk = new Uint8Array(32).fill(2)
const outsiderSk = new Uint8Array(32).fill(3)
const now = () => Math.floor(Date.now() / 1000)

const call = (relay: NostrRelayDO, path: string, sk: Uint8Array, body: unknown) =>
  relay.fetch(
    new Request(`http://relay.test${path}`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-pubkey": getPublicKey(sk) },
      body: JSON.stringify(body),
    })
  )

const post = async (relay: NostrRelayDO, sk: Uint8Array, kind: number, tags: string[][], content = "") => {
  const res = await call(relay, "/events", sk, finalizeEvent({ kind, created_at: now(), tags, content }, sk))
  return (await res.json()) as { accepted?: boolean }
}

const count = async (relay: NostrRelayDO, sk: Uint8Array, filter: object) => {
  const res = await call(relay, "/count", sk, filter)
  return ((await res.json()) as { count: number }).count
}

// A WebSocket that answers the relay's NIP-42 challenge as `sk`, then sends COUNT.
const countOverWebSocket = async (
  { relay }: ReturnType<typeof makeRelay>,
  sk: Uint8Array,
  filter: object
): Promise<number> => {
  const connId = `conn_test_${getPublicKey(sk).slice(0, 8)}`
  const sent: unknown[][] = []
  const ws = { tags: [connId], send: (m: string) => sent.push(JSON.parse(m) as unknown[]) }
  await relay.webSocketMessage(ws as never, JSON.stringify(["REQ", "probe", { kinds: [0], limit: 1 }]))
  const challenge = sent.find((f) => f[0] === "AUTH")?.[1] as string
  const authEvent = finalizeEvent(
    { kind: 22242, created_at: now(), tags: [["relay", "ws://relay.test"], ["challenge", challenge]], content: "" },
    sk
  )
  await relay.webSocketMessage(ws as never, JSON.stringify(["AUTH", authEvent]))
  await relay.webSocketMessage(ws as never, JSON.stringify(["COUNT", "c1", filter]))
  const frame = sent.find((f) => f[0] === "COUNT") as [string, string, { count: number }] | undefined
  if (frame === undefined) throw new Error(`no COUNT frame: ${JSON.stringify(sent)}`)
  return frame[2].count
}

describe("COUNT over WebSocket on a private channel", () => {
  test("members see the real count, outsiders see zero", async () => {
    const harness = makeRelay()
    const ch = "private-ws-count-channel"
    await post(harness.relay, ownerSk, 9007, [["h", ch], ["name", "secret"], ["visibility", "private"]])
    await post(harness.relay, ownerSk, 9, [["h", ch]], "one")
    const filter = { kinds: [9], "#h": [ch] }
    expect(await countOverWebSocket(harness, ownerSk, filter)).toBe(1)
    expect(await countOverWebSocket(harness, outsiderSk, filter)).toBe(0)
  })
})

describe("POST /count on a private channel", () => {
  test("members see the real count, outsiders see zero", async () => {
    const { relay } = makeRelay()
    const ch = "private-count-channel"
    await post(relay, ownerSk, 9007, [["h", ch], ["name", "secret"], ["visibility", "private"]])
    await post(relay, ownerSk, 9, [["h", ch]], "one")
    await post(relay, ownerSk, 9, [["h", ch]], "two")
    const filter = { kinds: [9], "#h": [ch] }
    expect(await count(relay, ownerSk, filter)).toBe(2)
    expect(await count(relay, outsiderSk, filter)).toBe(0)
  })

  test("an open channel counts for everyone", async () => {
    const { relay } = makeRelay()
    const ch = "open-count-channel"
    await post(relay, ownerSk, 9007, [["h", ch], ["name", "open"]])
    await post(relay, ownerSk, 9, [["h", ch]], "hello")
    const filter = { kinds: [9], "#h": [ch] }
    expect(await count(relay, outsiderSk, filter)).toBe(1)
  })
})
