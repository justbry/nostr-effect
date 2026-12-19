import { DatabaseSync } from "node:sqlite"
import { describe, expect, test } from "vite-plus/test"
import { Effect } from "effect"
import type { NostrEvent } from "../../../core/Schema.js"
import { finalizeEvent, getPublicKey } from "../../../wrappers/pure.js"
import type { PolicyDecision } from "../../core/policy/Policy.js"
import { createDoNip29Host, DM_OPEN_KIND, pGatedFilterDenied } from "./DoNip29Host.js"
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

type Cast = "owner" | "admin" | "member" | "outsider" | "newcomer"
const CASTS: readonly Cast[] = ["owner", "admin", "member", "outsider", "newcomer"]

interface Outcome {
  readonly accepted: boolean
  readonly reason: string
  readonly stored: boolean
  readonly event: NostrEvent
}

const harness = () => {
  const sql = makeSql()
  initDoSchema(sql)
  const store = makeDoSqliteStore(sql)
  const relayKey = "11".repeat(32)
  let host = createDoNip29Host(sql, store, relayKey)
  const sks = Object.fromEntries(
    CASTS.map((c, i) => [c, new Uint8Array(32).fill(i + 2)])
  ) as Record<Cast, Uint8Array>
  const pk = Object.fromEntries(CASTS.map((c) => [c, getPublicKey(sks[c])])) as Record<Cast, string>
  let clock = 1_000

  // Mirror the relay pipeline: policy (accept / reject / shadow), pre-store hook, store, post-store hook.
  const submit = (who: Cast, kind: number, tags: string[][], content = ""): Outcome => {
    const event = finalizeEvent({ kind, created_at: clock++, tags, content }, sks[who]) as unknown as NostrEvent
    const policy = Effect.runSync(
      host.module.policies[0]!({ event, connectionId: "c", remoteAddress: undefined }) as Effect.Effect<
        PolicyDecision
      >
    )
    if (policy._tag === "Reject") return { accepted: false, reason: policy.reason, stored: false, event }
    if (policy._tag === "Shadow") return { accepted: true, reason: "", stored: false, event }
    const hook = Effect.runSync(host.module.preStoreHook!(event))
    if (hook.action === "reject") return { accepted: false, reason: hook.reason, stored: false, event }
    Effect.runSync(store.storeEvent(event))
    Effect.runSync(host.module.postStoreHook!(event))
    return { accepted: true, reason: "", stored: true, event }
  }

  const query = (filter: Record<string, unknown>, viewer: Cast | undefined): NostrEvent[] =>
    [...Effect.runSync(store.queryEvents([filter as never]))].filter((e) =>
      host.canRead(e, viewer === undefined ? undefined : pk[viewer])
    )

  const roster = (channel: string): Record<string, string> => {
    const [e] = Effect.runSync(
      store.queryEvents([{ kinds: [39002], "#d": [channel], limit: 1 } as never])
    )
    return Object.fromEntries((e?.tags ?? []).filter((t) => t[0] === "p").map((t) => [t[1], t[3] ?? ""]))
  }

  const create = (visibility: "open" | "private", channel = crypto.randomUUID()): string => {
    expect(submit("owner", 9007, [["h", channel], ["name", "s-c"], ["visibility", visibility]]).accepted).toBe(true)
    expect(submit("owner", 9000, [["h", channel], ["p", pk.admin], ["role", "admin"]]).accepted).toBe(true)
    expect(submit("owner", 9000, [["h", channel], ["p", pk.member]]).accepted).toBe(true)
    return channel
  }

  return {
    submit, query, roster, create, pk, store,
    restart: () => {
      host = createDoNip29Host(sql, store, relayKey)
    },
  }
}

import {
  DM_HIDE_KIND,
  DM_VISIBILITY_KIND,
  deriveDmChannelId,
  dmChannelIdOf,
  dmHideInvalid,
  dmOpenInvalid,
  nextSnapshotTime,
  snapshotReadableBy,
} from "./DoDirectMessages.js"
import { bridgeOkMessage } from "./DoDirectMessageWire.js"
import { threadAncestryInvalid, MAX_THREAD_DEPTH, type AncestryEvent } from "./DoThreadAncestry.js"

const A = "aa".repeat(32)
const B = "bb".repeat(32)
const C = "cc".repeat(32)

describe("DM id derivation", () => {
  test("the same participants derive one UUID in any order, different sets differ", () => {
    const id = deriveDmChannelId([A, B])
    expect(id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/)
    expect(deriveDmChannelId([B, A, A])).toBe(id)
    expect(deriveDmChannelId([A, C])).not.toBe(id)
    expect(deriveDmChannelId([A, B, C])).not.toBe(id)
  })

  test("an open derives from the opener plus its p tags; a d tag names the DM instead", () => {
    expect(dmChannelIdOf({ pubkey: A, tags: [["p", B]] })).toBe(dmChannelIdOf({ pubkey: B, tags: [["p", A]] }))
    expect(dmChannelIdOf({ pubkey: A, tags: [["p", B], ["d", "named"]] })).toBe("named")
  })
})

describe("41010 validation (Buzz wording)", () => {
  test("needs another participant, at most eight, and 32-byte hex pubkeys", () => {
    expect(dmOpenInvalid({ pubkey: A, tags: [] })).toBe("invalid: pubkeys must contain at least 1 other participant")
    const nine = Array.from({ length: 9 }, (_, i) => ["p", String(i).repeat(64)])
    expect(dmOpenInvalid({ pubkey: A, tags: nine })).toBe(
      "invalid: pubkeys may contain at most 8 other participants (9 total)"
    )
    expect(dmOpenInvalid({ pubkey: A, tags: [["p", "zz"]] })).toBe("invalid: bad pubkey hex: zz")
    expect(dmOpenInvalid({ pubkey: A, tags: [["p", "ab"]] })).toBe("invalid: pubkey must be 32 bytes: ab")
    expect(dmOpenInvalid({ pubkey: A, tags: [["p", B]] })).toBeUndefined()
  })
})

describe("41012 validation (Buzz wording)", () => {
  const target = { isMember: true, isDm: true }
  test("needs a UUID h tag, a member sender and a DM", () => {
    const id = deriveDmChannelId([A, B])
    const ev = (h?: string) => ({ pubkey: A, tags: h === undefined ? [] : [["h", h]] })
    expect(dmHideInvalid(ev(), () => target)).toBe("invalid: missing h tag (channel_id)")
    expect(dmHideInvalid(ev("nope"), () => target)).toBe("invalid: bad channel_id format")
    expect(dmHideInvalid(ev(id), () => undefined)).toBe("forbidden: not a member of this DM")
    expect(dmHideInvalid(ev(id), () => ({ isMember: false, isDm: true }))).toBe("forbidden: not a member of this DM")
    expect(dmHideInvalid(ev(id), () => ({ isMember: true, isDm: false }))).toBe("invalid: channel is not a DM")
    expect(dmHideInvalid(ev(id), () => target)).toBeUndefined()
  })
})

describe("NIP-DV helpers", () => {
  test("a snapshot always advances past the one it replaces", () => {
    expect(nextSnapshotTime(100, undefined)).toBe(100)
    expect(nextSnapshotTime(100, 100)).toBe(101)
    expect(nextSnapshotTime(100, 250)).toBe(251)
  })

  test("only the p-tagged viewer reads a snapshot", () => {
    const snap = { kind: DM_VISIBILITY_KIND, pubkey: "11".repeat(32), tags: [["d", A], ["p", A]] }
    expect(snapshotReadableBy(snap, A)).toBe(true)
    expect(snapshotReadableBy(snap, B)).toBe(false)
    expect(snapshotReadableBy(snap, undefined)).toBe(false)
    expect(snapshotReadableBy({ ...snap, kind: 9 }, B)).toBe(true)
  })

  test("a filter naming kind 30622 loses the ids exemption; a kindless ids lookup keeps it", () => {
    const ids = ["11".repeat(32)]
    expect(pGatedFilterDenied([{ kinds: [DM_VISIBILITY_KIND], ids }], B)).toBeDefined()
    expect(pGatedFilterDenied([{ kinds: [DM_VISIBILITY_KIND], "#p": [B] }], B)).toBeUndefined()
    expect(pGatedFilterDenied([{ kinds: [DM_VISIBILITY_KIND], "#p": [A] }], B)).toBeDefined()
    expect(pGatedFilterDenied([{ ids }], B)).toBeUndefined()
  })
})

describe("bridge answers", () => {
  const open = { kind: 41010, pubkey: A, tags: [["p", B]] }
  test("an accepted 41010 answers response:{channel_id,created}", () => {
    const id = deriveDmChannelId([A, B])
    expect(bridgeOkMessage(open, true, "", false)).toBe(`response:${JSON.stringify({ channel_id: id, created: true })}`)
    expect(bridgeOkMessage(open, true, "", true)).toBe(`response:${JSON.stringify({ channel_id: id, created: false })}`)
  })
  test("an accepted 41012 answers {}; refusals and duplicates pass through", () => {
    expect(bridgeOkMessage({ kind: 41012, pubkey: A, tags: [] }, true, "", undefined)).toBe("{}")
    expect(bridgeOkMessage(open, false, "invalid: x", false)).toBe("invalid: x")
    expect(bridgeOkMessage(open, true, "duplicate: already processed", true)).toBe("duplicate: already processed")
    expect(bridgeOkMessage({ kind: 9, pubkey: A, tags: [] }, true, "", undefined)).toBe("")
  })
})

describe("NIP-10 ancestry (Buzz wording)", () => {
  const id = (c: string) => c.repeat(64)
  const mk = (i: string, tags: string[][], kind = 9): AncestryEvent => ({ id: id(i), kind, tags })
  const root = mk("1", [["h", "ch"]])
  const reply = mk("2", [["h", "ch"], ["e", id("1"), "", "reply"]])
  const store = new Map([root, reply, mk("3", [["h", "other"]]), mk("4", [])].map((e) => [e.id, e]))
  const lookup = (i: string) => store.get(i)
  const send = (tags: string[][], kind = 9) => threadAncestryInvalid({ id: id("9"), kind, tags: [["h", "ch"], ...tags] }, lookup)

  test("a reply to a missing parent is refused", () => {
    expect(send([["e", id("f"), "", "reply"]])).toBe("invalid: reply parent not found")
  })
  test("a parent in another channel, or none, is refused", () => {
    expect(send([["e", id("3"), "", "reply"]])).toBe("invalid: parent event belongs to a different channel")
    expect(send([["e", id("4"), "", "reply"]])).toBe("invalid: parent event has no channel association")
  })
  test("a root marker that is not the parent's root is refused", () => {
    expect(send([["e", id("f"), "", "root"], ["e", id("2"), "", "reply"]])).toBe(
      "invalid: root tag does not match thread ancestry"
    )
    expect(send([["e", id("2"), "", "root"], ["e", id("2"), "", "reply"]])).toBe(
      "invalid: root tag does not match thread ancestry"
    )
  })
  test("a correct reply, a nested reply and a top-level message pass", () => {
    expect(send([["e", id("1"), "", "reply"]])).toBeUndefined()
    expect(send([["e", id("1"), "", "root"], ["e", id("2"), "", "reply"]])).toBeUndefined()
    expect(send([])).toBeUndefined()
  })
  test("kinds Buzz does not thread-validate are left alone", () => {
    expect(send([["e", id("f"), "", "reply"]], 7)).toBeUndefined()
  })
  test("a reply nested deeper than the limit is refused", () => {
    const chain = new Map<string, AncestryEvent>([[root.id, root]])
    let prev = root.id
    for (let i = 0; i < MAX_THREAD_DEPTH; i++) {
      const eid = (i + 10).toString(16).padStart(64, "0")
      chain.set(eid, { id: eid, kind: 9, tags: [["h", "ch"], ["e", root.id, "", "root"], ["e", prev, "", "reply"]] })
      prev = eid
    }
    const deep = threadAncestryInvalid(
      { id: id("9"), kind: 9, tags: [["h", "ch"], ["e", root.id, "", "root"], ["e", prev, "", "reply"]] },
      (i) => chain.get(i)
    )
    expect(deep).toBe("invalid: thread depth limit exceeded")
  })
})

describe("DM host behavior", () => {
  const snapshot = (h: ReturnType<typeof harness>, viewer: Cast) =>
    h.query({ kinds: [DM_VISIBILITY_KIND], "#p": [h.pk[viewer]] }, viewer)[0]
  const hiddenIds = (h: ReturnType<typeof harness>, viewer: Cast) =>
    (snapshot(h, viewer)?.tags ?? []).filter((t) => t[0] === "h").map((t) => t[1])

  test("a participant-derived DM is private and hidden, and either side reopening reaches the same DM", () => {
    const h = harness()
    expect(h.submit("owner", DM_OPEN_KIND, [["p", h.pk.member]]).accepted).toBe(true)
    const [meta] = h.query({ kinds: [39000], "#t": ["dm"] }, "member")
    expect(meta?.tags.some((t) => t[0] === "hidden")).toBe(true)
    expect(meta?.tags.some((t) => t[0] === "private")).toBe(true)
    expect(meta?.tags.find((t) => t[0] === "d")?.[1]).toBe(deriveDmChannelId([h.pk.owner, h.pk.member]))
    expect(h.submit("member", DM_OPEN_KIND, [["p", h.pk.owner]]).accepted).toBe(true)
    expect(h.query({ kinds: [39000], "#t": ["dm"] }, "owner")).toHaveLength(1)
  })

  test("an open with no other participant is refused with Buzz's wording", () => {
    const h = harness()
    expect(h.submit("owner", DM_OPEN_KIND, []).reason).toBe("invalid: pubkeys must contain at least 1 other participant")
  })

  test("hide lists the DM in the viewer's snapshot only; reopen drops it and the snapshot advances", () => {
    const h = harness()
    h.submit("owner", DM_OPEN_KIND, [["p", h.pk.member]])
    const id = deriveDmChannelId([h.pk.owner, h.pk.member])
    expect(h.submit("owner", DM_HIDE_KIND, [["h", id]]).accepted).toBe(true)
    expect(hiddenIds(h, "owner")).toEqual([id])
    expect(hiddenIds(h, "member")).toEqual([])
    const hidden = snapshot(h, "owner")!
    expect(h.query({ kinds: [DM_VISIBILITY_KIND], "#p": [h.pk.owner] }, "member")).toHaveLength(0)
    expect(h.submit("owner", DM_OPEN_KIND, [["p", h.pk.member]]).accepted).toBe(true)
    expect(hiddenIds(h, "owner")).toEqual([])
    expect(snapshot(h, "owner")!.created_at).toBeGreaterThan(hidden.created_at)
  })

  test("the hidden set survives a restart", () => {
    const h = harness()
    h.submit("owner", DM_OPEN_KIND, [["p", h.pk.member]])
    const id = deriveDmChannelId([h.pk.owner, h.pk.member])
    h.submit("owner", DM_HIDE_KIND, [["h", id]])
    h.restart()
    h.submit("owner", DM_OPEN_KIND, [["p", h.pk.member]])
    expect(hiddenIds(h, "owner")).toEqual([])
  })

  test("only a member may hide, only a DM can be hidden, and clients cannot write a snapshot", () => {
    const h = harness()
    h.submit("owner", DM_OPEN_KIND, [["p", h.pk.member]])
    const id = deriveDmChannelId([h.pk.owner, h.pk.member])
    expect(h.submit("outsider", DM_HIDE_KIND, [["h", id]]).reason).toBe("forbidden: not a member of this DM")
    const channel = h.create("open")
    expect(h.submit("owner", DM_HIDE_KIND, [["h", channel]]).reason).toBe("invalid: channel is not a DM")
    expect(
      h.submit("owner", DM_VISIBILITY_KIND, [["d", h.pk.owner], ["p", h.pk.owner], ["h", id]]).accepted
    ).toBe(false)
  })

  test("a kinds:[] query matches nothing", () => {
    const h = harness()
    h.create("open")
    const all = Effect.runSync(h.store.queryEvents([{} as never]))
    expect(all.length).toBeGreaterThan(0)
    expect(Effect.runSync(h.store.queryEvents([{ kinds: [] } as never]))).toHaveLength(0)
  })
})

describe("NIP-10 validation on the host", () => {
  test("replies to unknown parents and with the wrong root are refused; a valid reply is stored", () => {
    const h = harness()
    const ch = h.create("open")
    const root = h.submit("owner", 9, [["h", ch]], "root").event
    const fake = "de".repeat(32)
    expect(h.submit("owner", 9, [["h", ch], ["e", fake, "", "reply"]], "x").reason).toBe("invalid: reply parent not found")
    expect(
      h.submit("owner", 9, [["h", ch], ["e", fake, "", "root"], ["e", root.id, "", "reply"]], "x").reason
    ).toBe("invalid: root tag does not match thread ancestry")
    expect(h.submit("owner", 9, [["h", ch], ["e", root.id, "", "reply"]], "ok").accepted).toBe(true)
  })
})
