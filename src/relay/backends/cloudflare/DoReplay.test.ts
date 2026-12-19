import { DatabaseSync } from "node:sqlite"
import { describe, expect, test, vi } from "vite-plus/test"
import { Effect } from "effect"
import type { NostrEvent } from "../../../core/Schema.js"
import { finalizeEvent, getPublicKey } from "../../../wrappers/pure.js"
import { createDoNip29Host } from "./DoNip29Host.js"
import { initDoSchema, makeDoSqliteStore, type SqlStorage } from "./DoSqliteStore.js"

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

const creator = new Uint8Array(32).fill(2)
const member = new Uint8Array(32).fill(5)
const outsider = new Uint8Array(32).fill(6)
const relayKey = "11".repeat(32)
const BASE = 1_700_000_000

/** Stored rows only: nothing here goes through a host, as after a restart over old data. */
const world = () => {
  const sql = makeSql()
  initDoSchema(sql)
  const store = makeDoSqliteStore(sql)
  const put = (signer: Uint8Array, kind: number, created_at: number, tags: string[][], content = ""): NostrEvent => {
    const event = finalizeEvent({ kind, created_at, tags, content }, signer) as unknown as NostrEvent
    Effect.runSync(store.storeEvent(event))
    return event
  }
  return { sql, store, put, host: () => createDoNip29Host(sql, store, relayKey) }
}

describe("group state replayed at startup", () => {
  test("every group is rebuilt, however many moderation events there are", () => {
    const w = world()
    const channels = Array.from({ length: 130 }, () => crypto.randomUUID())
    channels.forEach((ch, i) => {
      w.put(creator, 9007, BASE + 2 * i, [["h", ch], ["name", `c${i}`], ["visibility", "private"]])
      w.put(creator, 9000, BASE + 2 * i + 1, [["h", ch], ["p", getPublicKey(member)]])
    })
    // the oldest channel is the one a "newest 100" query leaves out
    const note = w.put(member, 9, BASE + 1000, [["h", channels[0]!]], "private words")
    const host = w.host()
    expect(host.canRead(note, getPublicKey(member))).toBe(true)
    expect(host.canRead(note, getPublicKey(outsider))).toBe(false)
    expect(host.canRead(note, undefined)).toBe(false)
  })

  test("a page boundary inside one second drops nothing", () => {
    const w = world()
    // 600 creations in the same second: more than a page, ordered by id within it
    const notes = Array.from({ length: 600 }, (_, i) => {
      const ch = crypto.randomUUID()
      w.put(creator, 9007, BASE, [["h", ch], ["name", `t${i}`], ["visibility", "private"]])
      return w.put(creator, 9, BASE + 10, [["h", ch]], `n${i}`)
    })
    const host = w.host()
    const unreadable = notes.filter((n) => !host.canRead(n, getPublicKey(creator)))
    expect(unreadable).toHaveLength(0)
    expect(notes.filter((n) => host.canRead(n, getPublicKey(outsider)))).toHaveLength(0)
  })

  test("a group whose creation is not stored is skipped with a warning; its messages stay unreadable", () => {
    const w = world()
    const lost = crypto.randomUUID()
    const kept = crypto.randomUUID()
    w.put(creator, 9001, BASE + 5, [["h", lost], ["p", getPublicKey(member)]])
    w.put(creator, 9007, BASE + 6, [["h", kept], ["name", "kept"], ["visibility", "private"]])
    const lostNote = w.put(member, 9, BASE + 7, [["h", lost]], "orphan")
    const keptNote = w.put(creator, 9, BASE + 8, [["h", kept]], "kept")
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined)
    try {
      const host = w.host() // used to throw "cannot build NIP-29 projections ... group not found"
      expect(warn).toHaveBeenCalledTimes(1)
      expect(String(warn.mock.calls[0]?.[0])).toContain(lost)
      expect(String(warn.mock.calls[0]?.[0])).not.toContain("orphan") // ids only, never content
      // deny by default for the group nothing vouches for, even for its former member
      expect(host.canRead(lostNote, getPublicKey(member))).toBe(false)
      expect(host.canRead(lostNote, getPublicKey(outsider))).toBe(false)
      expect(host.canRead(lostNote, undefined)).toBe(false)
      expect(host.canRead(lostNote, host.relayPubkey)).toBe(true)
      // the other group is rebuilt as usual
      expect(host.canRead(keptNote, getPublicKey(creator))).toBe(true)
      expect(host.canRead(keptNote, getPublicKey(outsider))).toBe(false)
    } finally {
      warn.mockRestore()
    }
  })
})
