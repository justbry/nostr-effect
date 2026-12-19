import { DatabaseSync } from "node:sqlite"
import { describe, expect, test } from "vite-plus/test"
import { Effect } from "effect"
import type { NostrEvent } from "../../../core/Schema.js"
import { finalizeEvent, getPublicKey } from "../../../wrappers/pure.js"
import { createDoNip29Host, THREAD_SUMMARY_KIND } from "./DoNip29Host.js"
import { initDoSchema, makeDoSqliteStore, type SqlStorage } from "./DoSqliteStore.js"

// node:sqlite behind the Durable Object SqlStorage surface the host uses.
const makeSql = (): SqlStorage => {
  const db = new DatabaseSync(":memory:")
  return {
    exec: (query: string, ...params: unknown[]) => {
      const stmt = db.prepare(query)
      const rows = /^\s*(select|pragma)/i.test(query) ? (stmt.all(...(params as never[])) as never[]) : []
      if (rows.length === 0 && !/^\s*(select|pragma)/i.test(query)) stmt.run(...(params as never[]))
      return { toArray: () => rows, one: () => rows[0] ?? null, rowsRead: 0, rowsWritten: 1 } as never
    },
  } as SqlStorage
}

const setup = () => {
  const sql = makeSql()
  initDoSchema(sql)
  const store = makeDoSqliteStore(sql)
  const host = createDoNip29Host(sql, store, "11".repeat(32))
  const sk = new Uint8Array(32).fill(7)
  const pubkey = getPublicKey(sk)
  let clock = 1_000
  const post = (tags: string[][], content = "m"): NostrEvent => {
    const event = finalizeEvent({ kind: 9, created_at: clock++, tags, content }, sk) as unknown as NostrEvent
    Effect.runSync(store.storeEvent(event))
    return event
  }
  return { host, post, pubkey }
}

const req = (extra: Record<string, unknown>) => ({ kinds: [THREAD_SUMMARY_KIND], ...extra })

describe("threadSummariesForFilter", () => {
  test("one signed summary per thread with replies, scoped to the channel", () => {
    const { host, post } = setup()
    const rootA = post([["h", "chan"]])
    const rootB = post([["h", "chan"]])
    post([["h", "chan"], ["e", rootA.id, "", "reply"]])
    post([["h", "chan"], ["e", rootA.id, "", "reply"]])
    post([["h", "chan"], ["e", rootB.id, "", "reply"]])
    const rootC = post([["h", "other"]])
    post([["h", "other"], ["e", rootC.id, "", "reply"]])

    const out = host.threadSummariesForFilter(req({ "#h": ["chan"] }))
    expect(out).toHaveLength(2)
    const counts = new Map(out.map((e) => [e.tags[0]?.[1], JSON.parse(e.content).reply_count]))
    expect(counts.get(rootA.id)).toBe(2)
    expect(counts.get(rootB.id)).toBe(1)
    for (const e of out) {
      expect(e.kind).toBe(THREAD_SUMMARY_KIND)
      expect(e.pubkey).toBe(host.relayPubkey)
      expect(e.tags).toEqual([["e", e.tags[0]![1]], ["d", e.tags[0]![1]], ["h", "chan"]])
    }
  })

  test("#e narrows to the named root and limit caps the result", () => {
    const { host, post } = setup()
    const a = post([["h", "chan"]])
    const b = post([["h", "chan"]])
    post([["h", "chan"], ["e", a.id, "", "reply"]])
    post([["h", "chan"], ["e", b.id, "", "reply"]])
    const only = host.threadSummariesForFilter(req({ "#h": ["chan"], "#e": [a.id] }))
    expect(only.map((e) => e.tags[0]?.[1])).toEqual([a.id])
    expect(host.threadSummariesForFilter(req({ "#h": ["chan"], limit: 1 }))).toHaveLength(1)
  })

  test("returns nothing without 39005 in kinds or without #h", () => {
    const { host, post } = setup()
    const root = post([["h", "chan"]])
    post([["h", "chan"], ["e", root.id, "", "reply"]])
    expect(host.threadSummariesForFilter({ kinds: [9], "#h": ["chan"] })).toEqual([])
    expect(host.threadSummariesForFilter(req({}))).toEqual([])
    expect(host.threadSummariesForFilter(null)).toEqual([])
  })

  test("threads with no replies and unthreaded events get no summary", () => {
    const { host, post } = setup()
    post([["h", "chan"]])
    post([["h", "chan"]])
    expect(host.threadSummariesForFilter(req({ "#h": ["chan"] }))).toEqual([])
  })
})
