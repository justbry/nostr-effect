import { describe, expect, test } from "vite-plus/test"
import { schnorr } from "@noble/curves/secp256k1"
import { sha256 } from "@noble/hashes/sha256"
import { bytesToHex } from "@noble/hashes/utils"
import {
  attestedOwner,
  parseAuthTagJson,
  schnorrVerify,
  singleAuthTag,
  verifyAuthTagForAuthEvent,
  verifyOwnerAttestation,
} from "./DoOwnerAttestation.js"

// NIP-OA spec test vector (also the vector in Buzz's crates/buzz-sdk/src/nip_oa.rs).
const SPEC_OWNER = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
const SPEC_AGENT = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
const SPEC_CONDITIONS = "kind=1&created_at<1713957000"
const SPEC_SIG =
  "8b7df2575caf0a108374f8471722b233c53f9ff827a8b0f91861966c3b9dd5cb2e189eae9f49d72187674c2f5bd244145e10ff86c9f257ffe65a1ee5f108b369"
const specTag = ["auth", SPEC_OWNER, SPEC_CONDITIONS, SPEC_SIG]

const ownerSk = new Uint8Array(32).fill(7)
const ownerPk = bytesToHex(schnorr.getPublicKey(ownerSk))
const agentSk = new Uint8Array(32).fill(8)
const agentPk = bytesToHex(schnorr.getPublicKey(agentSk))
const sign = (agent: string, conditions: string) =>
  bytesToHex(schnorr.sign(sha256(new TextEncoder().encode(`nostr:agent-auth:${agent}:${conditions}`)), ownerSk))
const tagFor = (conditions: string, agent = agentPk): string[] => ["auth", ownerPk, conditions, sign(agent, conditions)]
const verify = (tag: readonly string[], createdAt = 1000, agent = agentPk) =>
  verifyAuthTagForAuthEvent(tag, agent, createdAt, schnorrVerify)

describe("verifyAuthTagForAuthEvent (Buzz verify_auth_tag_for_auth_event)", () => {
  test("the NIP-OA spec vector verifies and names the owner", () => {
    expect(verify(specTag, 1713956999, SPEC_AGENT)).toBe(SPEC_OWNER)
  })

  test("created_at clauses are strict on both sides, against the signed event's created_at", () => {
    expect(verify(specTag, 1713957000, SPEC_AGENT)).toBeUndefined()
    expect(verify(specTag, 1713957001, SPEC_AGENT)).toBeUndefined()
    expect(verify(tagFor("created_at>1000"), 1000)).toBeUndefined()
    expect(verify(tagFor("created_at>1000"), 1001)).toBe(ownerPk)
    expect(verify(tagFor("created_at>10&created_at<20"), 15)).toBe(ownerPk)
    expect(verify(tagFor("created_at>10&created_at<20"), 20)).toBeUndefined()
  })

  test("kind= clauses are syntax-checked but not evaluated at admission", () => {
    expect(verify(tagFor("kind=9"))).toBe(ownerPk)
    expect(verify(tagFor("kind=65535"))).toBe(ownerPk)
    expect(verify(tagFor("kind=65536"))).toBeUndefined()
    expect(verify(tagFor("kind=09"))).toBeUndefined()
    expect(verify(tagFor("kind="))).toBeUndefined()
    expect(verify(tagFor(""))).toBe(ownerPk)
  })

  test("malformed conditions are refused before the signature matters", () => {
    for (const bad of ["kind=9&", "&kind=9", "kind=9&&kind=1", "kind=9 ", " kind=9", "created_at<01", "created_at<4294967296", "color=red", "kind=-1", "created_at<1.5"]) {
      expect(verify(tagFor(bad))).toBeUndefined()
    }
    expect(verify(tagFor("created_at<4294967295"))).toBe(ownerPk)
  })

  test("a signature for another agent, other conditions or a flipped bit is refused", () => {
    expect(verify(tagFor("kind=9", agentPk), 1000, "ab".repeat(32))).toBeUndefined()
    expect(verify(["auth", ownerPk, "kind=9", sign(agentPk, "kind=1")])).toBeUndefined()
    const good = tagFor("kind=9")
    const flipped = `${good[3]!.slice(0, 127)}${good[3]!.endsWith("0") ? "1" : "0"}`
    expect(verify([good[0]!, good[1]!, good[2]!, flipped])).toBeUndefined()
  })

  test("self-attestation, uppercase hex, short fields and wrong shapes are refused", () => {
    expect(verify(["auth", agentPk, "", sign(agentPk, "")])).toBeUndefined()
    const t = tagFor("")
    expect(verify([t[0]!, ownerPk.toUpperCase(), t[2]!, t[3]!])).toBeUndefined()
    expect(verify([t[0]!, t[1]!, t[2]!, t[3]!.toUpperCase()])).toBeUndefined()
    expect(verify([t[0]!, t[1]!.slice(1), t[2]!, t[3]!])).toBeUndefined()
    expect(verify(t.slice(0, 3))).toBeUndefined()
    expect(verify([...t, "extra"])).toBeUndefined()
    expect(verify(["authx", t[1]!, t[2]!, t[3]!])).toBeUndefined()
  })

  test("an owner key that is not a curve point is refused, not thrown", () => {
    const off = "00".repeat(32)
    expect(verify(["auth", off, "", "00".repeat(64)])).toBeUndefined()
  })
})

describe("verifyOwnerAttestation (NIP-42 AUTH event)", () => {
  const event = (tags: string[][], createdAt = 1000) => ({ pubkey: agentPk, created_at: createdAt, tags })
  test("one valid tag yields the owner", () => {
    expect(verifyOwnerAttestation(event([tagFor("kind=9")]), schnorrVerify)).toBe(ownerPk)
  })
  test("two auth tags are ambiguous and count as none", () => {
    expect(verifyOwnerAttestation(event([tagFor(""), tagFor("kind=9")]), schnorrVerify)).toBeUndefined()
  })
  test("no auth tag is no credential", () => {
    expect(verifyOwnerAttestation(event([["relay", "ws://x"]]), schnorrVerify)).toBeUndefined()
  })
})

describe("carriers", () => {
  test("parseAuthTagJson takes only a JSON array of four strings starting with auth", () => {
    const t = tagFor("")
    expect(parseAuthTagJson(JSON.stringify(t))).toEqual(t)
    for (const bad of [null, undefined, "", "not json", "{}", "[]", JSON.stringify(t.slice(0, 3)), JSON.stringify(["nope", ...t.slice(1)]), JSON.stringify([...t.slice(0, 3), 5]), `${JSON.stringify(t)}, ${JSON.stringify(t)}`]) {
      expect(parseAuthTagJson(bad as string | null | undefined)).toBeUndefined()
    }
  })

  test("singleAuthTag returns the only auth tag", () => {
    const t = tagFor("")
    expect(singleAuthTag([["relay", "x"], t])).toEqual(t)
    expect(singleAuthTag([t, t])).toBeUndefined()
    expect(singleAuthTag([])).toBeUndefined()
  })

  test("attestedOwner takes the tag or its JSON and needs the signed created_at", () => {
    const t = tagFor("created_at<2000")
    expect(attestedOwner(agentPk, { tag: t, createdAt: 1000 })).toBe(ownerPk)
    expect(attestedOwner(agentPk, { tag: JSON.stringify(t), createdAt: 1000 })).toBe(ownerPk)
    expect(attestedOwner(agentPk, { tag: t, createdAt: 2000 })).toBeUndefined()
    expect(attestedOwner(agentPk, { tag: t, createdAt: undefined })).toBeUndefined()
    expect(attestedOwner(agentPk, { tag: undefined, createdAt: 1000 })).toBeUndefined()
    expect(attestedOwner(agentPk, undefined)).toBeUndefined()
    expect(attestedOwner("ab".repeat(32), { tag: t, createdAt: 1000 })).toBeUndefined()
  })
})
