import { describe, expect, test } from "vite-plus/test"
import { Effect } from "effect"
import type { NostrEvent } from "../../../core/Schema.js"
import { NipRegistry, NipRegistryLive } from "../../core/nip/NipRegistry.js"
import { DefaultModules, Nip16Module, Nip17Module } from "../../core/nip/modules/index.js"
import { GIFT_WRAP_KIND, partitionRestoredSubscriptions, pGatedFilterDenied } from "./DoNip29Host.js"

const ME = "aa".repeat(32)
const OTHER = "bb".repeat(32)

const event = (kind: number, tags: string[][] = []): NostrEvent =>
  ({ id: "00".repeat(32), pubkey: ME, created_at: 1, kind, tags, content: "", sig: "" }) as unknown as NostrEvent

const treatment = (kind: number, tags: string[][] = []) =>
  Effect.runSync(Nip16Module.preStoreHook!(event(kind, tags)))

describe("NIP-11 advertisement for the Buzz-parity NIPs", () => {
  const info = Effect.runSync(
    Effect.gen(function* () {
      return (yield* NipRegistry).getRelayInfo()
    }).pipe(Effect.provide(NipRegistryLive([...DefaultModules, Nip17Module])))
  )

  test.each([2, 10, 17, 23, 25, 38, 56])("advertises NIP-%i", (nip) => {
    expect(info.supported_nips).toContain(nip)
  })

  test("does not advertise NIP-43 (no relay-wide membership enforcement)", () => {
    expect(info.supported_nips).not.toContain(43)
  })

  test("NIP-17 is opt-in: the default module set does not claim it", () => {
    const base = Effect.runSync(
      Effect.gen(function* () {
        return (yield* NipRegistry).getRelayInfo()
      }).pipe(Effect.provide(NipRegistryLive(DefaultModules)))
    )
    expect(base.supported_nips).not.toContain(17)
  })
})

describe("kinds behind the advertised NIPs are treated per spec", () => {
  test("NIP-02 follow list (kind 3) and NIP-17 DM relay list (10050) replace per author", () => {
    for (const kind of [3, 10050]) {
      const out = treatment(kind)
      expect(out.action).toBe("replace")
    }
  })

  test("NIP-23 long-form (30023, 30024) and NIP-38 status (30315) replace per author and d tag", () => {
    for (const kind of [30023, 30024, 30315]) {
      const out = treatment(kind, [["d", "slug"]])
      expect(out.action).toBe("replace")
      expect((out as { deleteFilter: { dTag?: string } }).deleteFilter.dTag).toBe("slug")
    }
  })

  test("NIP-25 reaction (7), NIP-56 report (1984), NIP-59 gift wrap (1059) and NIP-10 replies (1) are stored", () => {
    for (const kind of [7, 1984, 1059, 1]) {
      expect(treatment(kind, [["e", "11".repeat(32)], ["p", OTHER]]).action).toBe("store")
    }
  })
})

describe("NIP-17: gift wraps are readable only by the recipient", () => {
  const wrapFilter = (extra: Record<string, unknown>) => [{ kinds: [GIFT_WRAP_KIND], ...extra }]

  test("denies a gift-wrap REQ without #p", () => {
    expect(pGatedFilterDenied(wrapFilter({}), ME)).toBeDefined()
  })

  test("denies a gift-wrap REQ naming another pubkey, or an unauthenticated reader", () => {
    expect(pGatedFilterDenied(wrapFilter({ "#p": [OTHER] }), ME)).toBeDefined()
    expect(pGatedFilterDenied(wrapFilter({ "#p": [ME] }), undefined)).toBeDefined()
    expect(pGatedFilterDenied(wrapFilter({ "#p": [ME, OTHER] }), ME)).toBeDefined()
  })

  test("denies a filter with no kinds and no #p (it can match gift wraps)", () => {
    expect(pGatedFilterDenied([{ limit: 5 }], ME)).toBeDefined()
  })

  test("allows the recipient, an unrelated kind, and an ids lookup", () => {
    expect(pGatedFilterDenied(wrapFilter({ "#p": [ME] }), ME)).toBeUndefined()
    expect(pGatedFilterDenied([{ kinds: [7] }], ME)).toBeUndefined()
    expect(pGatedFilterDenied(wrapFilter({ ids: ["11".repeat(32)] }), ME)).toBeUndefined()
  })
})

describe("restored subscriptions are re-gated after a wake", () => {
  const row = (conn: string, sub: string, filters: unknown) => ({
    conn_id: conn,
    sub_id: sub,
    filters: typeof filters === "string" ? filters : JSON.stringify(filters),
  })
  const auth = new Map([["c1", ME]])

  test("drops a saved gift-wrap subscription without #p and keeps a recipient one", () => {
    const { keep, denied } = partitionRestoredSubscriptions(
      [
        row("c1", "old", [{ kinds: [GIFT_WRAP_KIND] }]),
        row("c1", "mine", [{ kinds: [GIFT_WRAP_KIND], "#p": [ME] }]),
        row("c1", "chat", [{ kinds: [9] }]),
      ],
      auth
    )
    expect(keep.map((r) => r.sub_id)).toEqual(["mine", "chat"])
    expect(denied.map((r) => r.sub_id)).toEqual(["old"])
    expect(denied[0]?.reason).toContain("p-gated")
  })

  test("drops a subscription whose connection has no stored auth, and unreadable filters", () => {
    const { keep, denied } = partitionRestoredSubscriptions(
      [row("c2", "x", [{ kinds: [GIFT_WRAP_KIND], "#p": [ME] }]), row("c1", "bad", "not json"), row("c1", "obj", {})],
      auth
    )
    expect(keep).toEqual([])
    expect(denied.map((r) => r.sub_id)).toEqual(["x", "bad", "obj"])
  })
})
