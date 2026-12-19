import { describe, test, expect } from "vite-plus/test"
import { schnorr } from "@noble/curves/secp256k1"
import { sha256 } from "@noble/hashes/sha256"
import { bytesToHex } from "@noble/hashes/utils"
import {
  DELETION_DENIED,
  checkDeletion,
  checkEdit,
  isAuthorOnlyEvent,
  isReadableBy,
  kTagKinds,
  verifyOwnerAttestation,
  type GuardEnv,
  type GuardEvent,
  type GuardGroup,
} from "./DoGuards.js"

const hex = (c: string) => c.repeat(64)
const AUTHOR = hex("a")
const OTHER = hex("b")
const OWNER = hex("c")
const ID = (n: number) => n.toString(16).padStart(64, "0")

const ev = (id: string, pubkey: string, kind: number, tags: string[][] = []): GuardEvent => ({ id, pubkey, kind, tags })

const group = (over: Partial<{ isPrivate: boolean; archived: boolean; members: string[]; admins: string[] }> = {}): GuardGroup => ({
  isPrivate: over.isPrivate ?? false,
  archived: over.archived ?? false,
  isMember: (p) => (over.members ?? []).includes(p),
  isAdmin: (p) => (over.admins ?? []).includes(p),
})

const envOf = (
  events: GuardEvent[],
  groups: Record<string, GuardGroup> = {},
  owners: Record<string, string> = {}
): GuardEnv => ({
  getEvent: (id) => events.find((e) => e.id === id),
  getGroup: (id) => groups[id],
  isAgentOwner: (agent, owner) => owners[agent] === owner,
})

const reminder = ev(ID(1), AUTHOR, 30300, [["d", "x"]])
const note = ev(ID(2), AUTHOR, 1)
const del = (pubkey: string, tags: string[][], kind = 5) => ev(ID(99), pubkey, kind, tags)

describe("author-only classification", () => {
  test("k tags count only as canonical decimals", () => {
    expect(kTagKinds([["k", "30300"], ["k", "030300"], ["k", "+30300"], ["k", "x"], ["k", "0"]])).toEqual([30300, 0])
  })
  test("a deletion is author-only iff its k tag names an author-only kind", () => {
    expect(isAuthorOnlyEvent(del(AUTHOR, [["e", ID(1)], ["k", "30300"]]))).toBe(true)
    expect(isAuthorOnlyEvent(del(AUTHOR, [["e", ID(1)], ["k", "030300"]]))).toBe(false)
    expect(isAuthorOnlyEvent(del(AUTHOR, [["e", ID(1)]]))).toBe(false)
    expect(isAuthorOnlyEvent(reminder)).toBe(true)
  })
  test("only the author reads author-only events", () => {
    const d = del(AUTHOR, [["e", ID(1)], ["k", "30300"]])
    expect(isReadableBy(d, AUTHOR)).toBe(true)
    expect(isReadableBy(d, OTHER)).toBe(false)
    expect(isReadableBy(d, undefined)).toBe(false)
    expect(isReadableBy(note, OTHER)).toBe(true)
  })
})

describe("kind:5 deletion", () => {
  const env = envOf([reminder, note])
  const kinds = (k: string) => [["e", ID(1)], ["k", k]]

  test("exactly one target", () => {
    expect(checkDeletion(env, del(AUTHOR, [["e", ID(1)], ["e", ID(2)]]))).toContain("got e=2, a=0")
    expect(checkDeletion(env, del(AUTHOR, [["e", ID(1)], ["a", "30300:" + AUTHOR + ":x"]]))).toContain("got e=1, a=1")
    expect(checkDeletion(env, del(AUTHOR, []))).toContain("got e=0, a=0")
  })
  test("a missing target and a stranger's target get the same denial", () => {
    expect(checkDeletion(env, del(OTHER, [["e", ID(77)]]))).toBe(DELETION_DENIED)
    expect(checkDeletion(env, del(OTHER, [["e", ID(1)]]))).toBe(DELETION_DENIED)
    expect(checkDeletion(env, del(OTHER, kinds("30300")))).toBe(DELETION_DENIED)
    expect(checkDeletion(env, del(OTHER, kinds("1")))).toBe(DELETION_DENIED)
  })
  test("an author-only target requires the exact k tag", () => {
    expect(checkDeletion(env, del(AUTHOR, [["e", ID(1)]]))).toContain('requires ["k","30300"]')
    expect(checkDeletion(env, del(AUTHOR, kinds("1")))).toContain("requires")
    expect(checkDeletion(env, del(AUTHOR, kinds("030300")))).toContain("requires")
    expect(checkDeletion(env, del(AUTHOR, kinds("+30300")))).toContain("requires")
    expect(checkDeletion(env, del(AUTHOR, kinds("30300")))).toBeUndefined()
  })
  test("a public target may not claim an author-only kind", () => {
    expect(checkDeletion(env, del(AUTHOR, [["e", ID(2)], ["k", "30300"]]))).toContain("does not match")
    expect(checkDeletion(env, del(AUTHOR, [["e", ID(2)], ["k", "1"]]))).toBeUndefined()
  })
  test("a private deletion cannot itself be deleted", () => {
    const priv = ev(ID(5), AUTHOR, 5, [["e", ID(1)], ["k", "30300"]])
    const e = envOf([priv])
    expect(checkDeletion(e, del(AUTHOR, [["e", ID(5)]]))).toBe("invalid: cannot delete a private deletion request")
    expect(checkDeletion(e, del(AUTHOR, [["e", ID(5)], ["k", "5"]]))).toBe("invalid: cannot delete a private deletion request")
    expect(checkDeletion(e, del(OTHER, [["e", ID(5)]]))).toBe(DELETION_DENIED)
    const pub = ev(ID(6), AUTHOR, 5, [["e", ID(2)], ["k", "1"]])
    expect(checkDeletion(envOf([pub]), del(AUTHOR, [["e", ID(6)]]))).toBeUndefined()
  })
  test("artifacts cannot be deleted with kind 5", () => {
    const art = ev(ID(7), AUTHOR, 45010, [["h", "g"]])
    expect(checkDeletion(envOf([art], { g: group() }), del(AUTHOR, [["e", ID(7)]]))).toContain("artifacts cannot be deleted")
  })
  test("an archived channel, or a private one the sender left, reads as a missing target", () => {
    const msg = ev(ID(8), AUTHOR, 9, [["h", "g"]])
    expect(checkDeletion(envOf([msg], { g: group({ archived: true }) }), del(AUTHOR, [["e", ID(8)]]))).toBe(DELETION_DENIED)
    expect(checkDeletion(envOf([msg], { g: group({ isPrivate: true }) }), del(AUTHOR, [["e", ID(8)]]))).toBe(DELETION_DENIED)
    expect(checkDeletion(envOf([msg], { g: group({ isPrivate: true, members: [AUTHOR] }) }), del(AUTHOR, [["e", ID(8)]]))).toBeUndefined()
    expect(checkDeletion(envOf([msg], { g: group() }), del(AUTHOR, [["e", ID(8)]]))).toBeUndefined()
  })
  test("the NIP-OA owner of the author may delete; a stranger may not", () => {
    const agentMsg = ev(ID(9), AUTHOR, 9, [["h", "g"]])
    const e = envOf([agentMsg], { g: group() }, { [AUTHOR]: OWNER })
    expect(checkDeletion(e, del(OWNER, [["e", ID(9)]]))).toBeUndefined()
    expect(checkDeletion(e, del(OTHER, [["e", ID(9)]]))).toBe(DELETION_DENIED)
  })
  test("a-tag deletions: k tag and authority", () => {
    const coord = `30300:${AUTHOR}:x`
    expect(checkDeletion(env, del(AUTHOR, [["a", coord]]))).toContain("requires")
    expect(checkDeletion(env, del(AUTHOR, [["a", coord], ["k", "1"]]))).toContain("requires")
    expect(checkDeletion(env, del(AUTHOR, [["a", coord], ["k", "30300"]]))).toBeUndefined()
    expect(checkDeletion(env, del(OTHER, [["a", coord], ["k", "30300"]]))).toBe(DELETION_DENIED)
    expect(checkDeletion(env, del(AUTHOR, [["a", "nope"]]))).toBe("invalid: invalid a-tag format")
  })
})

describe("kind:9005 redaction", () => {
  const msg = ev(ID(1), AUTHOR, 9, [["h", "g"]])
  const redact = (pubkey: string, target: string, h: string) => del(pubkey, [["e", target], ["h", h]], 9005)
  const groups = { g: group({ admins: [OWNER] }), other: group({ admins: [OTHER] }) }

  test("authors and channel admins may redact; strangers get the shared denial", () => {
    const env = envOf([msg], groups)
    expect(checkDeletion(env, redact(AUTHOR, ID(1), "g"))).toBeUndefined()
    expect(checkDeletion(env, redact(OWNER, ID(1), "g"))).toBeUndefined()
    expect(checkDeletion(env, redact(OTHER, ID(1), "g"))).toBe(DELETION_DENIED)
  })
  test("the target must live in the named, unarchived channel", () => {
    const env = envOf([msg], groups)
    expect(checkDeletion(env, redact(OTHER, ID(1), "other"))).toBe(DELETION_DENIED)
    expect(checkDeletion(env, redact(OWNER, ID(404), "g"))).toBe(DELETION_DENIED)
    expect(checkDeletion(envOf([msg], { g: group({ archived: true, admins: [OWNER] }) }), redact(OWNER, ID(1), "g"))).toBe(DELETION_DENIED)
  })
  test("a removed author of a private channel may not redact", () => {
    expect(checkDeletion(envOf([msg], { g: group({ isPrivate: true }) }), redact(AUTHOR, ID(1), "g"))).toBe(DELETION_DENIED)
  })
  test("the NIP-OA owner may redact an agent message without being a member", () => {
    const env = envOf([msg], { g: group({ isPrivate: true }) }, { [AUTHOR]: OWNER })
    expect(checkDeletion(env, redact(OWNER, ID(1), "g"))).toBeUndefined()
  })
})

describe("kind:40003 edit", () => {
  const msg = ev(ID(1), AUTHOR, 9, [["h", "g"]])
  const edit = (pubkey: string, h = "g") => ev(ID(50), pubkey, 40003, [["e", ID(1)], ["h", h]])

  test("a third party may not edit", () => {
    expect(checkEdit(envOf([msg], { g: group() }), edit(OTHER))).toBe("restricted: must be event author to edit")
  })
  test("the author and the NIP-OA owner may edit", () => {
    const env = envOf([msg], { g: group() }, { [AUTHOR]: OWNER })
    expect(checkEdit(env, edit(AUTHOR))).toBeUndefined()
    expect(checkEdit(env, edit(OWNER))).toBeUndefined()
  })
  test("a removed author of a private channel may not edit", () => {
    expect(checkEdit(envOf([msg], { g: group({ isPrivate: true }) }), edit(AUTHOR))).toBe("restricted: not a channel member")
  })
  test("target must exist in the same channel", () => {
    expect(checkEdit(envOf([], { g: group() }), edit(AUTHOR))).toContain("not found")
    expect(checkEdit(envOf([msg], { g: group() }), edit(AUTHOR, "elsewhere"))).toContain("different channel")
  })
})

describe("NIP-OA attestation", () => {
  const ownerSk = schnorr.utils.randomPrivateKey()
  const ownerPk = bytesToHex(schnorr.getPublicKey(ownerSk))
  const sign = (agent: string, conditions: string) =>
    bytesToHex(schnorr.sign(sha256(new TextEncoder().encode(`nostr:agent-auth:${agent}:${conditions}`)), ownerSk))
  const verify = (sig: string, message: string, owner: string) =>
    schnorr.verify(sig, sha256(new TextEncoder().encode(message)), owner)
  const auth = (conditions: string, sig = sign(AUTHOR, conditions)) => ({
    pubkey: AUTHOR,
    created_at: 1000,
    tags: [["auth", ownerPk, conditions, sig]],
  })

  test("a valid tag yields the owner", () => {
    expect(verifyOwnerAttestation(auth("kind=9"), verify)).toBe(ownerPk)
    expect(verifyOwnerAttestation(auth(""), verify)).toBe(ownerPk)
  })
  test("a signature for another agent or other conditions is refused", () => {
    expect(verifyOwnerAttestation({ ...auth("kind=9"), pubkey: OTHER }, verify)).toBeUndefined()
    expect(verifyOwnerAttestation(auth("kind=9", sign(AUTHOR, "kind=1")), verify)).toBeUndefined()
  })
  test("malformed or unmet conditions and duplicate tags are refused", () => {
    expect(verifyOwnerAttestation(auth("kind=09"), verify)).toBeUndefined()
    expect(verifyOwnerAttestation(auth("kind=9&"), verify)).toBeUndefined()
    expect(verifyOwnerAttestation(auth("created_at<500"), verify)).toBeUndefined()
    expect(verifyOwnerAttestation(auth("created_at<2000"), verify)).toBe(ownerPk)
    const dup = auth("kind=9")
    expect(verifyOwnerAttestation({ ...dup, tags: [...dup.tags, ...dup.tags] }, verify)).toBeUndefined()
  })
})
