import { DatabaseSync } from "node:sqlite"
import { describe, expect, test } from "vite-plus/test"
import { Effect } from "effect"
import type { NostrEvent } from "../../../core/Schema.js"
import { finalizeEvent, getPublicKey } from "../../../wrappers/pure.js"
import type { PolicyDecision } from "../../core/policy/Policy.js"
import { createDoNip29Host, DM_OPEN_KIND } from "./DoNip29Host.js"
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
    submit, query, roster, create, pk,
    restart: () => {
      host = createDoNip29Host(sql, store, relayKey)
    },
  }
}

describe("9002 visibility", () => {
  test("owner makes an open channel private; it then hides from outsiders", () => {
    const h = harness()
    const ch = h.create("open")
    expect(h.query({ kinds: [39000], "#d": [ch] }, "outsider")).toHaveLength(1)
    const r = h.submit("owner", 9002, [["h", ch], ["visibility", "private"]])
    expect(r.accepted).toBe(true)
    const meta = h.query({ kinds: [39000], "#d": [ch] }, "member")
    expect(meta[0]?.tags.some((t) => t[0] === "private")).toBe(true)
    expect(h.query({ kinds: [39000], "#d": [ch] }, "outsider")).toHaveLength(0)
  })

  test("a non-owner cannot change visibility", () => {
    const h = harness()
    const ch = h.create("open")
    expect(h.submit("outsider", 9002, [["h", ch], ["visibility", "private"]]).accepted).toBe(false)
    expect(h.submit("member", 9002, [["h", ch], ["visibility", "private"]]).accepted).toBe(false)
    expect(h.query({ kinds: [39000], "#d": [ch] }, "outsider")).toHaveLength(1)
  })

  test("editing about on a private channel keeps it private", () => {
    const h = harness()
    const ch = h.create("private")
    expect(h.submit("owner", 9002, [["h", ch], ["about", "hello"]]).accepted).toBe(true)
    const meta = h.query({ kinds: [39000], "#d": [ch] }, "member")[0]!
    expect(meta.tags.some((t) => t[0] === "private")).toBe(true)
    expect(meta.tags.find((t) => t[0] === "about")?.[1]).toBe("hello")
  })

  test("visibility open from the owner makes a private channel readable again", () => {
    const h = harness()
    const ch = h.create("private")
    h.submit("owner", 9002, [["h", ch], ["visibility", "open"]])
    expect(h.query({ kinds: [39000], "#d": [ch] }, "outsider")).toHaveLength(1)
  })

  test("the visibility survives a restart (replay)", () => {
    const h = harness()
    const ch = h.create("open")
    h.submit("owner", 9002, [["h", ch], ["visibility", "private"]])
    h.restart()
    expect(h.query({ kinds: [39000], "#d": [ch] }, "outsider")).toHaveLength(0)
  })
})

describe("private channel reads", () => {
  test("outsiders cannot read metadata, roster, notes or canvas; members and the owner can", () => {
    const h = harness()
    const ch = h.create("private")
    h.submit("owner", 9, [["h", ch]], "note")
    h.submit("owner", 40100, [["h", ch]], "canvas")
    const looks: Record<string, unknown>[] = [
      { kinds: [39000], "#d": [ch] },
      { kinds: [39002], "#d": [ch] },
      { kinds: [9], "#h": [ch] },
      { kinds: [40100], "#h": [ch] },
    ]
    for (const look of looks) {
      expect(h.query(look, "owner").length).toBeGreaterThan(0)
      expect(h.query(look, "member").length).toBeGreaterThan(0)
      expect(h.query(look, "outsider")).toHaveLength(0)
      expect(h.query(look, "newcomer")).toHaveLength(0)
      expect(h.query(look, undefined)).toHaveLength(0)
    }
  })

  test("an open channel stays readable by outsiders", () => {
    const h = harness()
    const ch = h.create("open")
    h.submit("owner", 9, [["h", ch]], "note")
    expect(h.query({ kinds: [9], "#h": [ch] }, "outsider")).toHaveLength(1)
    expect(h.query({ kinds: [39002], "#d": [ch] }, "outsider")).toHaveLength(1)
  })

  test("a removed member keeps their own removal notification only", () => {
    const h = harness()
    const ch = h.create("private")
    h.submit("owner", 9001, [["h", ch], ["p", h.pk.member]])
    expect(h.query({ kinds: [9], "#h": [ch] }, "member")).toHaveLength(0)
    const removal = h.query({ kinds: [44101], "#p": [h.pk.member] }, "member")
    expect(removal).toHaveLength(1)
    expect(h.query({ kinds: [44101], "#p": [h.pk.member] }, "outsider")).toHaveLength(0)
  })
})

describe("private channel writes", () => {
  test("an outsider cannot 9021-join a private channel", () => {
    const h = harness()
    const ch = h.create("private")
    const r = h.submit("outsider", 9021, [["h", ch]])
    expect(r.accepted).toBe(false)
    expect(r.reason).toContain("channel is private")
    expect(h.roster(ch)[h.pk.outsider]).toBeUndefined()
  })

  test("an outsider can still join an open channel", () => {
    const h = harness()
    const ch = h.create("open")
    expect(h.submit("outsider", 9021, [["h", ch]]).accepted).toBe(true)
    expect(h.roster(ch)[h.pk.outsider]).toBe("member")
  })

  test("an outsider cannot 9000-add self or a newcomer to a private channel", () => {
    const h = harness()
    const ch = h.create("private")
    for (const target of [h.pk.outsider, h.pk.newcomer]) {
      const r = h.submit("outsider", 9000, [["h", ch], ["p", target]])
      expect(r.accepted).toBe(false)
      expect(r.reason).toContain("not a channel member")
    }
    expect(h.roster(ch)[h.pk.outsider]).toBeUndefined()
    expect(h.roster(ch)[h.pk.newcomer]).toBeUndefined()
  })

  test("a private member may add a plain member but not grant a role", () => {
    const h = harness()
    const ch = h.create("private")
    expect(h.submit("member", 9000, [["h", ch], ["p", h.pk.newcomer]]).accepted).toBe(true)
    const r = h.submit("member", 9000, [["h", ch], ["p", h.pk.outsider], ["role", "admin"]])
    expect(r.accepted).toBe(false)
    expect(r.reason).toContain("only owners/admins may grant elevated roles")
  })
})

describe("silently ignored authority (open channels)", () => {
  test("9000 role admin by an outsider or member: accepted, no effect", () => {
    const h = harness()
    for (const who of ["outsider", "member"] as const) {
      const ch = h.create("open")
      const r = h.submit(who, 9000, [["h", ch], ["p", h.pk.newcomer], ["role", "admin"]])
      expect(r.accepted).toBe(true)
      expect(r.stored).toBe(false)
      expect(h.roster(ch)[h.pk.newcomer]).toBeUndefined()
    }
  })

  test("9000 changing an active member's role by a non-elevated actor is rejected", () => {
    const h = harness()
    for (const who of ["outsider", "member"] as const) {
      const ch = h.create("open")
      // Demote the owner, and promote/demote a plain member: all refused, roster untouched.
      for (const [target, role] of [[h.pk.owner, "member"], [h.pk.member, "admin"], [h.pk.admin, "member"]] as const) {
        const before = h.roster(ch)[target]
        const r = h.submit(who, 9000, [["h", ch], ["p", target], ["role", role]])
        expect(r.accepted).toBe(false)
        expect(r.reason).toContain("only owners/admins may change an active member's role")
        expect(h.roster(ch)[target]).toBe(before)
      }
    }
  })

  test("an ignored role grant is not replayed after a restart", () => {
    const h = harness()
    const ch = h.create("open")
    h.submit("outsider", 9000, [["h", ch], ["p", h.pk.outsider], ["role", "owner"]])
    h.restart()
    expect(h.roster(ch)[h.pk.outsider]).toBeUndefined()
  })

  test("9000 role admin by an admin still takes effect", () => {
    const h = harness()
    const ch = h.create("open")
    expect(h.submit("admin", 9000, [["h", ch], ["p", h.pk.newcomer], ["role", "admin"]]).stored).toBe(true)
    expect(h.roster(ch)[h.pk.newcomer]).toBe("admin")
  })

  test("9001 admin removing the sole owner: accepted, owner stays", () => {
    const h = harness()
    const ch = h.create("open")
    const r = h.submit("admin", 9001, [["h", ch], ["p", h.pk.owner]])
    expect(r.accepted).toBe(true)
    expect(r.stored).toBe(false)
    expect(h.roster(ch)[h.pk.owner]).toBe("owner")
  })

  test("9001 by a plain member or outsider is still refused", () => {
    const h = harness()
    const ch = h.create("open")
    expect(h.submit("member", 9001, [["h", ch], ["p", h.pk.owner]]).accepted).toBe(false)
    expect(h.submit("outsider", 9001, [["h", ch], ["p", h.pk.member]]).accepted).toBe(false)
  })
})

describe("9005 delete-event", () => {
  const noteIn = (h: ReturnType<typeof harness>, ch: string): NostrEvent =>
    h.submit("owner", 9, [["h", ch]], "contract note").event
  const exists = (h: ReturnType<typeof harness>, id: string): boolean =>
    h.query({ ids: [id] }, "owner").length > 0

  test("owner deletes a note they did not write", () => {
    const h = harness()
    const ch = h.create("open")
    const note = h.submit("member", 9, [["h", ch]], "member note").event
    expect(h.submit("owner", 9005, [["h", ch], ["e", note.id]]).accepted).toBe(true)
    expect(exists(h, note.id)).toBe(false)
  })

  test("an author deletes their own note", () => {
    const h = harness()
    const ch = h.create("open")
    const note = h.submit("member", 9, [["h", ch]]).event
    expect(h.submit("member", 9005, [["h", ch], ["e", note.id]]).accepted).toBe(true)
    expect(exists(h, note.id)).toBe(false)
  })

  test("a member or outsider cannot delete another's note", () => {
    const h = harness()
    const ch = h.create("open")
    const note = noteIn(h, ch)
    for (const who of ["member", "outsider"] as const) {
      const r = h.submit(who, 9005, [["h", ch], ["e", note.id]])
      expect(r.accepted).toBe(false)
      // A member can read the note, so the older sentence is safe; an outsider gets
      // the non-revealing denial Buzz's e2e_author_only_deletion requires.
      if (who === "member") expect(r.reason).toContain("event author or channel owner/admin")
      else expect(r.reason).toBe("invalid: deletion target not found or not deletable by you")
    }
    expect(exists(h, note.id)).toBe(true)
  })

  test("an event from another channel cannot be deleted through this one", () => {
    const h = harness()
    const a = h.create("open")
    const b = h.create("open")
    const note = noteIn(h, b)
    expect(h.submit("owner", 9005, [["h", a], ["e", note.id]]).accepted).toBe(false)
    expect(exists(h, note.id)).toBe(true)
  })

  test("moderation history is never deletable", () => {
    const h = harness()
    const ch = h.create("open")
    const add = h.submit("owner", 9000, [["h", ch], ["p", h.pk.newcomer]]).event
    expect(h.submit("owner", 9005, [["h", ch], ["e", add.id]]).accepted).toBe(false)
  })
})

describe("9005 removal notice (kind 40099)", () => {
  const notices = (h: ReturnType<typeof harness>, ch: string, viewer: Cast | undefined): NostrEvent[] =>
    h.query({ kinds: [40099], "#h": [ch] }, viewer)

  test("a 9005 leaves a relay-signed message_deleted tombstone naming target and actor", () => {
    const h = harness()
    const ch = h.create("open")
    const note = h.submit("member", 9, [["h", ch]], "gone soon").event
    expect(h.submit("owner", 9005, [["h", ch], ["e", note.id]]).accepted).toBe(true)
    const [notice, ...rest] = notices(h, ch, "member")
    expect(rest).toHaveLength(0)
    expect(notice?.pubkey).toMatch(/^[0-9a-f]{64}$/)
    expect(notice?.pubkey).not.toBe(h.pk.owner)
    expect(notice?.tags).toEqual([["h", ch]])
    expect(JSON.parse(notice?.content ?? "{}")).toEqual({
      type: "message_deleted",
      actor: h.pk.owner,
      target_event_id: note.id,
    })
  })

  test("moderation metadata on the 9005 is copied into the notice", () => {
    const h = harness()
    const ch = h.create("open")
    const note = h.submit("member", 9, [["h", ch]], "spam").event
    h.submit("owner", 9005, [["h", ch], ["e", note.id], ["action_id", "a1"], ["reason_code", "spam"], ["public_reason", "off topic"]])
    const [notice] = notices(h, ch, "owner")
    expect(JSON.parse(notice?.content ?? "{}")).toEqual({
      type: "message_deleted",
      actor: h.pk.owner,
      target_event_id: note.id,
      action_id: "a1",
      reason_code: "spam",
      public_reason: "off topic",
    })
  })

  test("deleting an already-deleted target adds no second notice", () => {
    const h = harness()
    const ch = h.create("open")
    const note = h.submit("member", 9, [["h", ch]], "once").event
    h.submit("owner", 9005, [["h", ch], ["e", note.id]])
    h.submit("owner", 9005, [["h", ch], ["e", note.id]])
    expect(notices(h, ch, "owner")).toHaveLength(1)
  })

  test("a refused 9005 leaves no notice", () => {
    const h = harness()
    const ch = h.create("open")
    const note = h.submit("owner", 9, [["h", ch]], "keep").event
    expect(h.submit("member", 9005, [["h", ch], ["e", note.id]]).accepted).toBe(false)
    expect(notices(h, ch, "owner")).toHaveLength(0)
  })

  test("in a private channel only members read the notice", () => {
    const h = harness()
    const ch = h.create("private")
    const note = h.submit("member", 9, [["h", ch]], "secret").event
    h.submit("owner", 9005, [["h", ch], ["e", note.id]])
    expect(notices(h, ch, "member")).toHaveLength(1)
    expect(notices(h, ch, "outsider")).toHaveLength(0)
    expect(notices(h, ch, undefined)).toHaveLength(0)
  })

  test("a kind 5 self-delete leaves no notice (Buzz emits one for 9005 only)", () => {
    const h = harness()
    const ch = h.create("open")
    const note = h.submit("member", 9, [["h", ch]], "mine").event
    expect(h.submit("member", 5, [["e", note.id], ["h", ch]]).accepted).toBe(true)
    expect(notices(h, ch, "owner")).toHaveLength(0)
  })
})

describe("41010 dm open", () => {
  test("owner opens a DM with a newcomer; the DM 39000 lists them and only participants read it", () => {
    const h = harness()
    const id = crypto.randomUUID()
    const r = h.submit("owner", DM_OPEN_KIND, [["p", h.pk.newcomer], ["d", id]])
    expect(r.accepted).toBe(true)
    const filter = { kinds: [39000], "#t": ["dm"] }
    const seen = h.query(filter, "owner")
    expect(seen).toHaveLength(1)
    expect(seen[0]?.tags.some((t) => t[0] === "p" && t[1] === h.pk.newcomer)).toBe(true)
    expect(h.query(filter, "newcomer")).toHaveLength(1)
    expect(h.query(filter, "outsider")).toHaveLength(0)
    expect(h.submit("outsider", 9, [["h", id]], "hi").accepted).toBe(false)
    expect(h.submit("newcomer", 9, [["h", id]], "hi").accepted).toBe(true)
  })

  test("the DM survives a restart and still carries its tags", () => {
    const h = harness()
    const id = crypto.randomUUID()
    h.submit("owner", DM_OPEN_KIND, [["p", h.pk.newcomer], ["d", id]])
    h.restart()
    expect(h.query({ kinds: [39000], "#t": ["dm"] }, "newcomer")).toHaveLength(1)
  })

  test("a DM needs a participant and an unused id", () => {
    const h = harness()
    const id = crypto.randomUUID()
    expect(h.submit("owner", DM_OPEN_KIND, [["d", id]]).accepted).toBe(false)
    expect(h.submit("owner", DM_OPEN_KIND, [["p", h.pk.newcomer], ["d", id]]).accepted).toBe(true)
    expect(h.submit("outsider", DM_OPEN_KIND, [["p", h.pk.newcomer], ["d", id]]).accepted).toBe(false)
  })
})

describe("review fixes", () => {
  test("a 9002 that names only `closed` keeps a private channel private", () => {
    const h = harness()
    const ch = h.create("private")
    expect(h.submit("owner", 9002, [["h", ch], ["closed"]]).accepted).toBe(true)
    const meta = h.query({ kinds: [39000], "#d": [ch] }, "member")[0]!
    expect(meta.tags.some((t) => t[0] === "private")).toBe(true)
    expect(h.query({ kinds: [39000], "#d": [ch] }, "outsider")).toHaveLength(0)
  })

  test("a 41010 DM open is readable only by its participants", () => {
    const h = harness()
    const dm = crypto.randomUUID()
    expect(h.submit("owner", DM_OPEN_KIND, [["d", dm], ["p", h.pk.member]]).accepted).toBe(true)
    const filter = { kinds: [DM_OPEN_KIND] }
    expect(h.query(filter, "owner")).toHaveLength(1)
    expect(h.query(filter, "member")).toHaveLength(1)
    expect(h.query(filter, "outsider")).toHaveLength(0)
    expect(h.query(filter, undefined)).toHaveLength(0)
  })

  test("a DM open respects the target's channel_add_policy", () => {
    const h = harness()
    expect(h.submit("newcomer", 10100, [], JSON.stringify({ channel_add_policy: "nobody" })).accepted).toBe(true)
    const refused = h.submit("owner", DM_OPEN_KIND, [["d", crypto.randomUUID()], ["p", h.pk.newcomer]])
    expect(refused.accepted).toBe(false)
    expect(refused.reason).toContain("policy:nobody")
    // Without a policy the same open is fine.
    expect(h.submit("owner", DM_OPEN_KIND, [["d", crypto.randomUUID()], ["p", h.pk.member]]).accepted).toBe(true)
  })
})
