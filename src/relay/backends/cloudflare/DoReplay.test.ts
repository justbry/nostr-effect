import { DatabaseSync } from "node:sqlite"
import { describe, expect, test, vi } from "vite-plus/test"
import { Effect } from "effect"
import type { NostrEvent } from "../../../core/Schema.js"
import { hexToBytes } from "@noble/hashes/utils"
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
    fillDTag(event)
    return event
  }
  /** What the import door (and the store's parameterized write) do: `d_tag` of a 30000-39999 row. */
  const fillDTag = (event: NostrEvent): void => {
    if (event.kind < 30000 || event.kind >= 40000) return
    sql.exec("UPDATE events SET d_tag = ? WHERE id = ?", event.tags.find((t) => t[0] === "d")?.[1] ?? "", event.id)
  }
  return { sql, store, put, fillDTag, host: () => createDoNip29Host(sql, store, relayKey) }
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
      expect(host.replaySkipped).toBe(1)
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

describe("events of one second replay in arrival order, creations first", () => {
  const unreadableBy = (host: ReturnType<ReturnType<typeof world>["host"]>, notes: NostrEvent[], who: Uint8Array) =>
    notes.filter((n) => !host.canRead(n, getPublicKey(who)))

  test("a member add stored before its group's creation in the same second still applies", () => {
    const w = world()
    // 400 groups, one per second, so the replay crosses several batches; the add arrived first
    const notes = Array.from({ length: 400 }, (_, i) => {
      const ch = crypto.randomUUID()
      w.put(creator, 9000, BASE + i, [["h", ch], ["p", getPublicKey(member)]])
      w.put(creator, 9007, BASE + i, [["h", ch], ["name", `g${i}`], ["visibility", "private"]])
      return w.put(creator, 9, BASE + i + 1, [["h", ch]], `n${i}`)
    })
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined)
    try {
      const host = w.host()
      expect(host.replaySkipped).toBe(0)
      expect(warn).not.toHaveBeenCalled()
      expect(unreadableBy(host, notes, member)).toHaveLength(0)
      expect(notes.filter((n) => host.canRead(n, getPublicKey(outsider)))).toHaveLength(0)
    } finally {
      warn.mockRestore()
    }
  })

  test("a private flip stored before the creation of an open group in the same second still applies", () => {
    const w = world()
    const notes = Array.from({ length: 60 }, (_, i) => {
      const ch = crypto.randomUUID()
      w.put(creator, 9002, BASE + i, [["h", ch], ["visibility", "private"]])
      w.put(creator, 9007, BASE + i, [["h", ch], ["name", `g${i}`], ["visibility", "open"]])
      return w.put(creator, 9, BASE + i + 1, [["h", ch]], `n${i}`)
    })
    const host = w.host()
    expect(host.replaySkipped).toBe(0)
    // private after the flip: a stranger reads nothing, the creator everything
    expect(notes.filter((n) => host.canRead(n, getPublicKey(outsider)))).toHaveLength(0)
    expect(unreadableBy(host, notes, creator)).toHaveLength(0)
  })

  test("add, remove and re-add in one second end as a member; add and remove ends as none", () => {
    const w = world()
    const readded: NostrEvent[] = []
    const removed: NostrEvent[] = []
    for (let i = 0; i < 40; i += 1) {
      const a = crypto.randomUUID()
      const b = crypto.randomUUID()
      for (const ch of [a, b]) w.put(creator, 9007, BASE + 2 * i, [["h", ch], ["name", `g${i}`], ["visibility", "private"]])
      const t = BASE + 2 * i + 1
      const who = [["p", getPublicKey(member)]]
      w.put(creator, 9000, t, [["h", a], ...who], "add")
      w.put(creator, 9001, t, [["h", a], ...who], "remove")
      w.put(creator, 9000, t, [["h", a], ...who], "add again")
      w.put(creator, 9000, t, [["h", b], ...who], "add")
      w.put(creator, 9001, t, [["h", b], ...who], "remove")
      readded.push(w.put(creator, 9, t + 1, [["h", a]], `a${i}`))
      removed.push(w.put(creator, 9, t + 1, [["h", b]], `b${i}`))
    }
    const host = w.host()
    expect(host.replaySkipped).toBe(0)
    expect(unreadableBy(host, readded, member)).toHaveLength(0)
    expect(removed.filter((n) => host.canRead(n, getPublicKey(member)))).toHaveLength(0)
  })

  test("an event the engine refuses is logged with its id, kind and reason, counted, and the rest replays", () => {
    const w = world()
    const ch = crypto.randomUUID()
    const tags = [["h", ch], ["name", "once"], ["visibility", "private"]]
    w.put(creator, 9007, BASE, tags)
    const again = w.put(creator, 9007, BASE + 1, tags, "again")
    const note = w.put(creator, 9, BASE + 2, [["h", ch]], "after")
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined)
    try {
      const host = w.host()
      expect(host.replaySkipped).toBe(1)
      expect(warn).toHaveBeenCalledTimes(1)
      const line = String(warn.mock.calls[0]?.[0])
      expect(line).toContain(again.id)
      expect(line).toContain("kind 9007")
      expect(line).not.toContain("again") // never content
      expect(host.canRead(note, getPublicKey(creator))).toBe(true)
      expect(host.canRead(note, getPublicKey(outsider))).toBe(false)
    } finally {
      warn.mockRestore()
    }
  })
})

describe("groups that exist only as relay-signed projections (Buzz channels with no creation event)", () => {
  const relaySk = hexToBytes(relayKey)
  const relayPk = getPublicKey(relaySk)
  const admin = new Uint8Array(32).fill(7)
  const late = new Uint8Array(32).fill(8)
  const old = new Uint8Array(32).fill(9)
  const pkOf = getPublicKey

  const setup = () => {
    const w = world()
    /** A projection signed by `signer` (the relay key unless a test says otherwise). */
    const project = (kind: number, groupId: string, at: number, tags: string[][] = [], signer = relaySk): NostrEvent =>
      w.put(signer, kind, at, [["d", groupId], ...tags])
    const note = (signer: Uint8Array, groupId: string, at: number, content = "hello"): NostrEvent => w.put(signer, 9, at, [["h", groupId]], content)
    const ids = {
      explicit: crypto.randomUUID(),
      missingTags: crypto.randomUUID(),
      open: crypto.randomUUID(),
      noMembers: crypto.randomUUID(),
      laterEvents: crypto.randomUUID(),
    }
    const T = BASE + 100
    // 1. explicit private + closed, an admin and a member
    project(39000, ids.explicit, T, [["name", "explicit"], ["private"], ["closed"]])
    project(39001, ids.explicit, T, [["p", pkOf(admin), "", "admin"]])
    project(39002, ids.explicit, T, [["p", pkOf(admin)], ["p", pkOf(member)]])
    // 2. neither private/public nor open/closed: private and closed
    project(39000, ids.missingTags, T, [["name", "no flags"]])
    project(39002, ids.missingTags, T, [["p", pkOf(member)]])
    // 3. public and open
    project(39000, ids.open, T, [["name", "open"], ["public"], ["open"]])
    project(39002, ids.open, T, [["p", pkOf(member)]])
    // 4. a 39000 and nothing else: no members
    project(39000, ids.noMembers, T, [["name", "empty"], ["private"], ["closed"]])
    // 5. events after the projections apply on top; one before them is covered by them
    project(39000, ids.laterEvents, T, [["name", "later"], ["private"], ["closed"]])
    project(39002, ids.laterEvents, T, [["p", pkOf(member)]])
    w.put(creator, 9000, T - 50, [["h", ids.laterEvents], ["p", pkOf(old)]]) // before: the projection is silent on `old`, so `old` is not a member
    w.put(creator, 9000, T + 10, [["h", ids.laterEvents], ["p", pkOf(late)]])
    w.put(creator, 9001, T + 20, [["h", ids.laterEvents], ["p", pkOf(member)]])
    const notes = Object.fromEntries(Object.entries(ids).map(([k, id]) => [k, note(admin, id, T + 30, k)])) as Record<keyof typeof ids, NostrEvent>
    return { w, ids, notes, project, note, T }
  }

  test("the five groups are seeded from their projections, fail closed, and take later events on top", () => {
    const { w, notes } = setup()
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined)
    try {
      const host = w.host()
      expect(host.replaySeeded).toBe(5)
      expect(host.replaySkipped).toBe(0)
      expect(warn).not.toHaveBeenCalled()
      const reads = (n: NostrEvent, who: Uint8Array | undefined) => host.canRead(n, who === undefined ? undefined : pkOf(who))

      expect(reads(notes.explicit, member)).toBe(true)
      expect(reads(notes.explicit, admin)).toBe(true)
      expect(reads(notes.explicit, outsider)).toBe(false)
      expect(reads(notes.missingTags, member)).toBe(true)
      expect(reads(notes.missingTags, outsider)).toBe(false) // no tag at all: private
      expect(reads(notes.open, outsider)).toBe(true) // `public` is there
      expect(reads(notes.noMembers, member)).toBe(false) // no 39002: no members
      expect(reads(notes.noMembers, outsider)).toBe(false)
      for (const n of Object.values(notes)) expect(host.canRead(n, host.relayPubkey)).toBe(true)

      // the group with events on top: late was added, member removed, old (covered) never was one
      expect(reads(notes.laterEvents, late)).toBe(true)
      expect(reads(notes.laterEvents, member)).toBe(false)
      expect(reads(notes.laterEvents, old)).toBe(false)
    } finally {
      warn.mockRestore()
    }
  })

  test("the engine holds the admin role from 39001, and the relay is no member", () => {
    const { w, ids } = setup()
    w.host()
    const [admins] = Effect.runSync(w.store.queryEvents([{ kinds: [39001], authors: [relayPk], "#d": [ids.explicit], limit: 1 } as never]))
    const rows = (admins?.tags ?? []).filter((t) => t[0] === "p")
    expect(rows.map((t) => t[1])).toEqual([pkOf(admin)])
    expect(rows[0]).toContain("admin")
    const [members] = Effect.runSync(w.store.queryEvents([{ kinds: [39002], authors: [relayPk], "#d": [ids.explicit], limit: 1 } as never]))
    expect((members?.tags ?? []).filter((t) => t[0] === "p").map((t) => t[1]).sort()).toEqual([pkOf(admin), pkOf(member)].sort())
  })

  test("a projection that does not verify, or does not parse, leaves the group unseeded and counted", () => {
    const { w, project } = setup()
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined)
    const tamper = (event: NostrEvent): NostrEvent => {
      const bad = { ...event, tags: [...event.tags, ["name", "forged"]] } as NostrEvent
      return bad
    }
    const forged = crypto.randomUUID()
    const forgedMembers = crypto.randomUUID()
    const badPubkey = crypto.randomUUID()
    try {
      // 39000 with a changed tag but the old id and signature
      const meta = project(39000, forged, BASE + 100, [["private"]])
      Effect.runSync(w.store.deleteEvent(meta.id as never))
      Effect.runSync(w.store.storeEvent(tamper(meta)))
      w.fillDTag(meta)
      const forgedNote = w.put(admin, 9, BASE + 130, [["h", forged]], "x")
      // a good 39000 and a tampered 39002
      project(39000, forgedMembers, BASE + 100, [["private"]])
      const mem = project(39002, forgedMembers, BASE + 100, [["p", pkOf(member)]])
      Effect.runSync(w.store.deleteEvent(mem.id as never))
      Effect.runSync(w.store.storeEvent(tamper(mem)))
      w.fillDTag(mem)
      // a good 39000 and a 39002 naming something that is not a pubkey
      project(39000, badPubkey, BASE + 100, [["private"]])
      project(39002, badPubkey, BASE + 100, [["p", "not-a-key"]])
      const before = vi.mocked(warn).mock.calls.length
      const host = w.host()
      // the five Buzz groups of setup() are seeded; these three are not, each reported once
      expect(host.replaySeeded).toBe(5)
      expect(host.replaySkipped).toBe(3)
      expect(warn.mock.calls.length - before).toBe(3)
      expect(host.canRead(forgedNote, pkOf(member))).toBe(false)
      expect(host.canRead(forgedNote, pkOf(admin))).toBe(false)
      expect(host.canRead(forgedNote, host.relayPubkey)).toBe(true)
    } finally {
      warn.mockRestore()
    }
  })

  test("only the relay key's projections count, and a group with a stored creation is not seeded", () => {
    const w = world()
    const foreign = crypto.randomUUID()
    const created = crypto.randomUUID()
    // a 39000 signed by someone else is nobody's word for a group
    w.put(outsider, 39000, BASE + 100, [["d", foreign], ["public"], ["open"]])
    const foreignNote = w.put(outsider, 9, BASE + 110, [["h", foreign]], "x")
    // a group with its creation: its stale projections (naming an outsider) are not used
    w.put(creator, 9007, BASE, [["h", created], ["name", "real"], ["visibility", "private"]])
    w.put(relaySk, 39000, BASE + 100, [["d", created], ["public"], ["open"]])
    w.put(relaySk, 39002, BASE + 100, [["d", created], ["p", pkOf(outsider)]])
    const createdNote = w.put(creator, 9, BASE + 110, [["h", created]], "x")
    const host = w.host()
    expect(host.replaySeeded).toBe(0)
    expect(host.canRead(foreignNote, pkOf(outsider))).toBe(false)
    expect(host.canRead(createdNote, pkOf(outsider))).toBe(false)
    expect(host.canRead(createdNote, pkOf(creator))).toBe(true)
  })

  test("a removal after the 39002 applies even when a newer 39001 exists", () => {
    const w = world()
    const g = crypto.randomUUID()
    const t1 = BASE + 100
    w.put(relaySk, 39000, t1, [["d", g], ["private"], ["closed"]])
    w.put(relaySk, 39002, t1, [["d", g], ["p", pkOf(admin)], ["p", pkOf(member)]])
    const removal = w.put(creator, 9001, t1 + 10, [["h", g], ["p", pkOf(member)]])
    w.put(relaySk, 39001, t1 + 20, [["d", g], ["p", pkOf(admin), "", "admin"]])
    const note = w.put(admin, 9, t1 + 30, [["h", g]], "after")
    const host = w.host()
    expect(removal.created_at).toBeLessThan(t1 + 20)
    expect(host.replaySeeded).toBe(1)
    expect(host.replaySkipped).toBe(0)
    expect(host.canRead(note, pkOf(member))).toBe(false) // removed at t2, though the 39002 at t1 lists them
    expect(host.canRead(note, pkOf(admin))).toBe(true)
    expect(host.canRead(note, pkOf(outsider))).toBe(false)
  })

  test("the relay key is no member of a seeded group, even when its 39002 lists it", () => {
    const w = world()
    const g = crypto.randomUUID()
    w.put(relaySk, 39000, BASE + 100, [["d", g], ["private"], ["closed"]])
    w.put(relaySk, 39002, BASE + 100, [["d", g], ["p", relayPk], ["p", pkOf(member)]])
    const note = w.put(member, 9, BASE + 110, [["h", g]], "x")
    const host = w.host()
    expect(host.replaySeeded).toBe(1)
    const [members] = Effect.runSync(w.store.queryEvents([{ kinds: [39002], authors: [relayPk], "#d": [g], limit: 1 } as never]))
    expect((members?.tags ?? []).filter((t) => t[0] === "p").map((t) => t[1])).toEqual([pkOf(member)])
    expect(host.canRead(note, pkOf(member))).toBe(true)
    expect(host.canRead(note, pkOf(outsider))).toBe(false)
    expect(host.canRead(note, host.relayPubkey)).toBe(true) // the relay still reads everything
  })
})

