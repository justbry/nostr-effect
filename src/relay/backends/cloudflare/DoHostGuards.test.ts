import { DatabaseSync } from "node:sqlite"
import { describe, expect, test } from "vite-plus/test"
import { Effect } from "effect"
import { schnorr } from "@noble/curves/secp256k1"
import { sha256 } from "@noble/hashes/sha256"
import { bytesToHex } from "@noble/hashes/utils"
import type { NostrEvent } from "../../../core/Schema.js"
import { finalizeEvent, getPublicKey } from "../../../wrappers/pure.js"
import { createDoNip29Host } from "./DoNip29Host.js"
import { initDoSchema, makeDoSqliteStore, type SqlStorage } from "./DoSqliteStore.js"
import { DELETION_DENIED } from "./DoGuards.js"

// Wiring tests: the guards in DoGuards.ts must be reached through the host's
// policy, pre-store and post-store hooks, which WebSocket and HTTP writes share.

const makeSql = (): SqlStorage => {
  const db = new DatabaseSync(":memory:")
  return {
    exec: (query: string, ...params: unknown[]) => {
      const stmt = db.prepare(query)
      const reads = /^\s*(select|pragma)/i.test(query)
      const rows = reads ? (stmt.all(...(params as never[])) as never[]) : []
      if (!reads) stmt.run(...(params as never[]))
      return { toArray: () => rows, one: () => rows[0] ?? null, rowsRead: 0, rowsWritten: 1 } as never
    },
  } as SqlStorage
}

const key = (n: number) => new Uint8Array(32).fill(n)

const setup = () => {
  const sql = makeSql()
  initDoSchema(sql)
  const store = makeDoSqliteStore(sql)
  const host = createDoNip29Host(sql, store, "11".repeat(32))
  let clock = 1_000
  const sign = (sk: Uint8Array, kind: number, tags: string[][], content = "") =>
    finalizeEvent({ kind, created_at: clock++, tags, content }, sk) as unknown as NostrEvent
  const policy = host.module.policies?.[0]
  if (policy === undefined) throw new Error("host has no policy")
  const decide = (event: NostrEvent) =>
    Effect.runSync(policy({ event, connectionId: "c", remoteAddress: undefined }) as Effect.Effect<{ _tag: string; reason?: string }>)
  const stored = (event: NostrEvent) => {
    const hook = host.module.preStoreHook
    if (hook !== undefined) Effect.runSync(hook(event) as Effect.Effect<unknown>)
    Effect.runSync(store.storeEvent(event))
    const post = host.module.postStoreHook
    if (post !== undefined) Effect.runSync(post(event))
    return event
  }
  const has = (id: string) => Effect.runSync(store.queryEvents([{ ids: [id] } as never])).length > 0
  const channel = (owner: Uint8Array, id: string, visibility = "open") =>
    stored(sign(owner, 9007, [["h", id], ["name", id], ["visibility", visibility]]))
  return { host, sign, decide, stored, has, channel, sql }
}

const reason = (d: { _tag: string; reason?: string }) => (d._tag === "Reject" ? d.reason : d._tag)

describe("host wiring", () => {
  test("kind:5 from a stranger is rejected with the shared denial, from the author accepted", () => {
    const { sign, decide, stored } = setup()
    const msg = stored(sign(key(1), 1, []))
    expect(reason(decide(sign(key(2), 5, [["e", msg.id]])))).toBe(DELETION_DENIED)
    expect(decide(sign(key(1), 5, [["e", msg.id]]))._tag).toBe("Accept")
  })

  test("kind:5 of an author-only event needs k=30300, and k=030300 does not count", () => {
    const { sign, decide, stored } = setup()
    const reminder = stored(sign(key(1), 30300, [["d", "r"]]))
    expect(reason(decide(sign(key(1), 5, [["e", reminder.id]])))).toContain("requires")
    expect(reason(decide(sign(key(1), 5, [["e", reminder.id], ["k", "030300"]])))).toContain("requires")
    expect(decide(sign(key(1), 5, [["e", reminder.id], ["k", "30300"]]))._tag).toBe("Accept")
  })

  test("kind:40003 by a third party is rejected, by the author accepted", () => {
    const { sign, decide, stored, channel } = setup()
    channel(key(1), "g")
    const msg = stored(sign(key(1), 9, [["h", "g"]], "hi"))
    expect(reason(decide(sign(key(2), 40003, [["e", msg.id], ["h", "g"]], "x")))).toBe(
      "restricted: must be event author to edit"
    )
    expect(decide(sign(key(1), 40003, [["e", msg.id], ["h", "g"]], "x"))._tag).toBe("Accept")
  })

  test("kind:9005 deletes its target, and a stranger is denied", () => {
    const { sign, decide, stored, has, channel } = setup()
    channel(key(1), "g")
    const msg = stored(sign(key(1), 9, [["h", "g"]], "hi"))
    // A stranger gets the non-revealing denial, as in Buzz's own tests.
    const stranger = sign(key(2), 9005, [["e", msg.id], ["h", "g"]])
    expect(reason(decide(stranger))).toBe(DELETION_DENIED)
    // Nor can a stranger learn anything about a target in another channel or a missing one.
    expect(reason(decide(sign(key(2), 9005, [["e", "a".repeat(64)], ["h", "g"]])))).toBe(DELETION_DENIED)
    // A member of the channel can read the target, so the older Buzz sentence stays for them.
    stored(sign(key(1), 9000, [["h", "g"], ["p", getPublicKey(key(3))]]))
    expect(reason(decide(sign(key(3), 9005, [["e", msg.id], ["h", "g"]])))).toBe(
      "restricted: only the event author or channel owner/admin can delete an event"
    )
    const redaction = sign(key(1), 9005, [["e", msg.id], ["h", "g"]])
    expect(decide(redaction)._tag).toBe("Accept")
    stored(redaction)
    expect(has(msg.id)).toBe(false)
  })

  test("a NIP-OA owner may edit and delete an agent's message once the AUTH attests it", () => {
    const { host, sign, decide, stored, has, channel } = setup()
    const agent = key(3)
    const owner = key(4)
    channel(agent, "g", "private") // the owner is not a member: the engine alone would refuse the edit
    const msg = stored(sign(agent, 9, [["h", "g"]], "hi"))
    const ownerPk = getPublicKey(owner)
    const edit = sign(owner, 40003, [["e", msg.id], ["h", "g"]], "fix")
    expect(reason(decide(edit))).toBe("restricted: must be event author to edit")

    const sig = bytesToHex(
      schnorr.sign(sha256(new TextEncoder().encode(`nostr:agent-auth:${getPublicKey(agent)}:kind=9`)), owner)
    )
    host.recordOwnerAttestation(
      sign(agent, 22242, [["auth", ownerPk, "kind=9", sig]]) as NostrEvent
    )
    expect(decide(edit)._tag).toBe("Accept")
    const redaction = sign(owner, 9005, [["e", msg.id], ["h", "g"]])
    expect(decide(redaction)._tag).toBe("Accept")
    stored(redaction)
    expect(has(msg.id)).toBe(false)

    // kind:5 in an open channel: the core handler only deletes the sender's own
    // events, so the host's post-store hook must delete the owned agent's.
    channel(agent, "open-g")
    const open = stored(sign(agent, 9, [["h", "open-g"]], "hello"))
    const del = sign(owner, 5, [["e", open.id]])
    expect(decide(del)._tag).toBe("Accept")
    stored(del)
    expect(has(open.id)).toBe(false)
  })

  test("author-only events and their deletions are unreadable to others and leave COUNT", () => {
    const { host, sign, stored } = setup()
    const reminder = stored(sign(key(1), 30300, [["d", "r"]]))
    const deletion = stored(sign(key(1), 5, [["e", reminder.id], ["k", "30300"]]))
    const author = getPublicKey(key(1))
    const other = getPublicKey(key(2))
    expect(host.isReadableBy(deletion, author)).toBe(true)
    expect(host.isReadableBy(deletion, other)).toBe(false)
    expect(host.hiddenCount([{ kinds: [5] }], other)).toBe(1)
    expect(host.hiddenCount([{ kinds: [5] }], author)).toBe(0)
    expect(host.hiddenCount([{ kinds: [1] }], other)).toBe(0)
  })
})
