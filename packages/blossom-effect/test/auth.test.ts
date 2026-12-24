import { schnorr } from "@noble/curves/secp256k1"
import { sha256 } from "@noble/hashes/sha256"
import { bytesToHex } from "@noble/hashes/utils"
import { describe, expect, test } from "vite-plus/test"
import { MediaError } from "../src/errors.js"
import {
  FUTURE_SKEW_SECS,
  PROOF_WINDOW_SECS,
  extractBlossomAuth,
  normalizeServerHost,
  verifyBlossomAuthEvent,
  verifyEventSignature,
  verifyGetScope,
  verifySchnorr,
  type BlossomAuthEvent,
} from "../src/auth/token.js"

const HOST = "relay.test"
const NOW = 1_800_000_000
const X = "a".repeat(64)

/**
 * BIP-340 verification vectors, from
 * https://raw.githubusercontent.com/bitcoin/bips/master/bip-0340/test-vectors.csv
 * [index, public key, message, signature, expected].
 */
const BIP340: ReadonlyArray<readonly [number, string, string, string, boolean]> = [
  [
    0,
    "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0",
    true,
  ],
  [
    1,
    "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
    "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
    "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE33418906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A",
    true,
  ],
  [
    2,
    "DD308AFEC5777E13121FA72B9CC1B7CC0139715309B086C960E18FD969774EB8",
    "7E2D58D8B3BCDF1ABADEC7829054F90DDA9805AAB56C77333024B9D0A508B75C",
    "5831AAEED7B44BB74E5EAB94BA9D4294C49BCF2A60728D8B4C200F50DD313C1BAB745879A5AD954A72C45A91C3A51D3C7ADEA98D82F8481E0E1E03674A6F3FB7",
    true,
  ],
  [
    3,
    "25D1DFF95105F5253C4022F628A996AD3A0D95FBF21D468A1B33F8C160D8F517",
    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
    "7EB0509757E246F19449885651611CB965ECC1A187DD51B64FDA1EDC9637D5EC97582B9CB13DB3933705B32BA982AF5AF25FD78881EBB32771FC5922EFC66EA3",
    true,
  ],
  [
    4,
    "D69C3509BB99E412E68B0FE8544E72837DFA30746D8BE2AA65975F29D22DC7B9",
    "4DF3C3F68FCC83B27E9D42C90431A72499F17875C81A599B566C9889B9696703",
    "00000000000000000000003B78CE563F89A0ED9414F5AA28AD0D96D6795F9C6376AFB1548AF603B3EB45C9F8207DEE1060CB71C04E80F593060B07D28308D7F4",
    true,
  ],
  [
    5,
    "EEFDEA4CDB677750A420FEE807EACF21EB9898AE79B9768766E4FAA04A2D4A34",
    "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
    "6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E17776969E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B",
    false,
  ],
  [
    6,
    "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
    "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
    "FFF97BD5755EEEA420453A14355235D382F6472F8568A18B2F057A14602975563CC27944640AC607CD107AE10923D9EF7A73C643E166BE5EBEAFA34B1AC553E2",
    false,
  ],
  [
    7,
    "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
    "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
    "1FA62E331EDBC21C394792D2AB1100A7B432B013DF3F6FF4F99FCB33E0E1515F28890B3EDB6E7189B630448B515CE4F8622A954CFE545735AAEA5134FCCDB2BD",
    false,
  ],
  [
    8,
    "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
    "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
    "6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E177769961764B3AA9B2FFCB6EF947B6887A226E8D7C93E00C5ED0C1834FF0D0C2E6DA6",
    false,
  ],
  [
    9,
    "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
    "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
    "0000000000000000000000000000000000000000000000000000000000000000123DDA8328AF9C23A94C1FEECFD123BA4FB73476F0D594DCB65C6425BD186051",
    false,
  ],
  [
    10,
    "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
    "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
    "00000000000000000000000000000000000000000000000000000000000000017615FBAF5AE28864013C099742DEADB4DBA87F11AC6754F93780D5A1837CF197",
    false,
  ],
  [
    11,
    "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
    "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
    "4A298DACAE57395A15D0795DDBFD1DCB564DA82B0F269BC70A74F8220429BA1D69E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B",
    false,
  ],
  [
    12,
    "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
    "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F69E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B",
    false,
  ],
  [
    13,
    "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
    "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
    "6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E177769FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
    false,
  ],
  [
    14,
    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC30",
    "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
    "6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E17776969E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B",
    false,
  ],
  [
    15,
    "778CAA53B4393AC467774D09497A87224BF9FAB6F6E68B23086497324D6FD117",
    "",
    "71535DB165ECD9FBBC046E5FFAEA61186BB6AD436732FCCC25291A55895464CF6069CE26BF03466228F19A3A62DB8A649F2D560FAC652827D1AF0574E427AB63",
    true,
  ],
  [
    16,
    "778CAA53B4393AC467774D09497A87224BF9FAB6F6E68B23086497324D6FD117",
    "11",
    "08A20A0AFEF64124649232E0693C583AB1B9934AE63B4C3511F3AE1134C6A303EA3173BFEA6683BD101FA5AA5DBC1996FE7CACFC5A577D33EC14564CEC2BACBF",
    true,
  ],
  [
    17,
    "778CAA53B4393AC467774D09497A87224BF9FAB6F6E68B23086497324D6FD117",
    "0102030405060708090A0B0C0D0E0F1011",
    "5130F39A4059B43BC7CAC09A19ECE52B5D8699D1A71E3C52DA9AFDB6B50AC370C4A482B77BF960F8681540E25B6771ECE1E5A37FD80E5A51897C5566A97EA5A5",
    true,
  ],
  [
    18,
    "778CAA53B4393AC467774D09497A87224BF9FAB6F6E68B23086497324D6FD117",
    "99999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999",
    "403B12B0D8555A344175EA7EC746566303321E5DBFA8BE6F091635163ECA79A8585ED3E3170807E7C03B720FC54C7B23897FCBA0E9D0B4A06894CFD249F22367",
    true,
  ],
]

const sign = (tags: string[][], opts: { kind?: number; content?: string; created_at?: number; sk?: Uint8Array } = {}): BlossomAuthEvent => {
  const sk = opts.sk ?? schnorr.utils.randomPrivateKey()
  const pubkey = bytesToHex(schnorr.getPublicKey(sk))
  const kind = opts.kind ?? 24242
  const content = opts.content ?? "Upload test"
  const created_at = opts.created_at ?? NOW
  const id = bytesToHex(sha256(new TextEncoder().encode(JSON.stringify([0, pubkey, created_at, kind, tags, content]))))
  const sig = bytesToHex(schnorr.sign(id, sk))
  return { id, pubkey, created_at, kind, tags, content, sig }
}

const header = (event: unknown): string => `Nostr ${btoa(JSON.stringify(event)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")}`

const uploadTags = (sha: string, extra: string[][] = []): string[][] => [
  ["t", "upload"],
  ["x", sha],
  ["expiration", String(NOW + 55)],
  ["server", HOST],
  ...extra,
]

const statusOf = (f: () => void): number | "ok" => {
  try {
    f()
    return "ok"
  } catch (e) {
    if (!(e instanceof MediaError)) throw e
    expect(e.message).toBe(e.status === 401 ? "authentication failed" : "insufficient scope")
    return e.status
  }
}

const flip = (hex: string): string => (hex[0] === "0" ? "1" : "0") + hex.slice(1)

describe("BIP-340 test vectors through verifySchnorr", () => {
  test.each(BIP340)("vector %i", (_i, pub, msg, sig, expected) => {
    expect(verifySchnorr(sig, msg, pub)).toBe(expected)
    expect(verifySchnorr(sig.toLowerCase(), msg.toLowerCase(), pub.toLowerCase())).toBe(expected)
  })

  test("malformed hex answers false instead of throwing", () => {
    expect(verifySchnorr("zz", "00", "00")).toBe(false)
    expect(verifySchnorr("", "", "")).toBe(false)
  })
})

describe("verifyEventSignature", () => {
  const base = sign(uploadTags(X))
  const clone = (): Record<string, unknown> => JSON.parse(JSON.stringify(base)) as Record<string, unknown>

  test("accepts a correctly signed event", () => {
    expect(verifyEventSignature(clone())).toBe(true)
  })

  test.each([
    ["content", (e: Record<string, unknown>) => void (e.content = "tampered")],
    ["tags", (e: Record<string, unknown>) => void (e.tags = [["t", "get"]])],
    ["extra tag", (e: Record<string, unknown>) => void (e.tags = [...(e.tags as string[][]), ["x", "b".repeat(64)]])],
    ["created_at", (e: Record<string, unknown>) => void (e.created_at = NOW + 1)],
    ["kind", (e: Record<string, unknown>) => void (e.kind = 1)],
    ["pubkey", (e: Record<string, unknown>) => void (e.pubkey = bytesToHex(schnorr.getPublicKey(schnorr.utils.randomPrivateKey())))],
    ["id", (e: Record<string, unknown>) => void (e.id = flip(e.id as string))],
    ["sig", (e: Record<string, unknown>) => void (e.sig = flip(e.sig as string))],
    ["sig from another event", (e: Record<string, unknown>) => void (e.sig = sign([]).sig)],
  ])("rejects tampered %s", (_name, mutate) => {
    const e = clone()
    mutate(e)
    expect(verifyEventSignature(e)).toBe(false)
  })

  test.each([
    ["null", null],
    ["string", "event"],
    ["array", []],
    ["kind as string", { ...clone(), kind: "24242" }],
    ["content as number", { ...clone(), content: 1 }],
    ["created_at as string", { ...clone(), created_at: String(NOW) }],
    ["pubkey uppercase", { ...clone(), pubkey: base.pubkey.toUpperCase() }],
    ["pubkey short", { ...clone(), pubkey: base.pubkey.slice(2) }],
    ["pubkey as number", { ...clone(), pubkey: 1 }],
    ["tags as object", { ...clone(), tags: {} }],
    ["tag not an array", { ...clone(), tags: ["t"] }],
    ["tag item a number", { ...clone(), tags: [["expiration", 1]] }],
    ["id missing", { ...clone(), id: undefined }],
    ["id as number", { ...clone(), id: 1 }],
    ["sig missing", { ...clone(), sig: undefined }],
    ["sig as array", { ...clone(), sig: [] }],
    ["null prototype", Object.assign(Object.create(null) as object, clone())],
  ])("rejects a malformed event (%s) without throwing", (_name, value) => {
    expect(() => verifyEventSignature(value)).not.toThrow()
    expect(verifyEventSignature(value)).toBe(false)
  })
})

describe("verifyBlossomAuthEvent", () => {
  const ok = (e: BlossomAuthEvent, verb: "upload" | "get" = "upload", host = HOST, now = NOW) =>
    statusOf(() => verifyBlossomAuthEvent(e, verb, host, now))
  const withTag = (name: string, value: string | undefined) =>
    uploadTags(X).map((t) => (t[0] === name ? (value === undefined ? [name] : [name, value]) : t))

  test("accepts a signed, fresh upload proof", () => {
    expect(ok(sign(uploadTags(X)))).toBe("ok")
  })

  test.each([
    ["wrong kind", () => sign(uploadTags(X), { kind: 1 })],
    ["empty content", () => sign(uploadTags(X), { content: "  " })],
    ["missing t tag", () => sign(uploadTags(X).filter((t) => t[0] !== "t"))],
    ["t tag without a value", () => sign(withTag("t", undefined))],
    ["wrong verb", () => sign(withTag("t", "get"))],
    ["a second, wrong t tag", () => sign(uploadTags(X, [["t", "get"]]))],
    ["missing expiration", () => sign(uploadTags(X).filter((t) => t[0] !== "expiration"))],
    ["non-numeric expiration", () => sign(withTag("expiration", "soon"))],
    ["expiration now", () => sign(withTag("expiration", String(NOW)))],
    ["expired", () => sign(withTag("expiration", String(NOW - 1)))],
    ["stale created_at", () => sign(uploadTags(X), { created_at: NOW - PROOF_WINDOW_SECS - 1 })],
    ["future created_at", () => sign(uploadTags(X), { created_at: NOW + 60 })],
    ["created_at past the skew", () => sign(uploadTags(X), { created_at: NOW + FUTURE_SKEW_SECS + 1 })],
    ["server mismatch", () => sign(withTag("server", "evil.example"))],
    ["server on another port", () => sign(withTag("server", "relay.test:8443"))],
    ["tampered signature", () => ({ ...sign(uploadTags(X)), content: "tampered" })],
  ])("rejects %s with 401", (_name, make) => {
    expect(ok(make())).toBe(401)
  })

  test("window edges are inclusive", () => {
    expect(ok(sign(uploadTags(X), { created_at: NOW - PROOF_WINDOW_SECS }))).toBe("ok")
    expect(ok(sign(uploadTags(X), { created_at: NOW + FUTURE_SKEW_SECS }))).toBe("ok")
    expect(ok(sign(withTag("expiration", String(NOW + 1))))).toBe("ok")
  })

  test("the verb must match the t tag", () => {
    expect(ok(sign(withTag("t", "get")), "get")).toBe("ok")
    expect(ok(sign(uploadTags(X)), "get")).toBe(401)
  })

  test("a server tag is optional but binds when present", () => {
    expect(ok(sign(uploadTags(X).filter((t) => t[0] !== "server")))).toBe("ok")
    expect(ok(sign(uploadTags(X, [["server", "other.example"]])))).toBe("ok")
  })

  test.each([
    "relay.test",
    "RELAY.Test",
    "relay.test.",
    "https://relay.test",
    "http://relay.test/upload",
    "wss://relay.test:443/x",
    "relay.test:80",
    "relay.test:443",
  ])("server tag %s binds to relay.test after normalization", (server) => {
    expect(ok(sign(withTag("server", server)))).toBe("ok")
    expect(ok(sign(uploadTags(X)), "upload", `https://${server.replace(/^\w+:\/\//, "")}`)).toBe("ok")
  })
})

describe("normalizeServerHost", () => {
  test.each([
    ["relay.test", "relay.test"],
    ["HTTPS://Relay.Test/path?q", "relay.test"],
    ["relay.test.", "relay.test"],
    ["relay.test:80", "relay.test"],
    ["relay.test:443", "relay.test"],
    ["relay.test:8080", "relay.test:8080"],
    ["relay.test:4430", "relay.test:4430"],
    ["", ""],
  ])("%s -> %s", (input, want) => {
    expect(normalizeServerHost(input)).toBe(want)
  })
})

describe("verifyGetScope", () => {
  const scope = (tags: string[][], sha = X, host = HOST) => statusOf(() => verifyGetScope(sign(tags), sha, host))

  test("an x tag for the blob or a server tag for the host grants read", () => {
    expect(scope([["x", X]])).toBe("ok")
    expect(scope([["server", "https://RELAY.test/"]])).toBe("ok")
  })

  test("anything else is 403 insufficient scope", () => {
    expect(scope([["x", "b".repeat(64)]])).toBe(403)
    expect(scope([["server", "evil.example"]])).toBe(403)
    expect(scope([["server"]])).toBe(403)
    expect(scope([])).toBe(403)
  })
})

describe("extractBlossomAuth", () => {
  test("rejects a missing header, another scheme and bad base64", () => {
    expect(statusOf(() => extractBlossomAuth(null))).toBe(401)
    expect(statusOf(() => extractBlossomAuth("Bearer abc"))).toBe(401)
    expect(statusOf(() => extractBlossomAuth("Nostr !!!"))).toBe(401)
  })

  test("rejects JSON that is not an object with a tags array", () => {
    expect(statusOf(() => extractBlossomAuth(header(null)))).toBe(401)
    expect(statusOf(() => extractBlossomAuth(header({ kind: 24242 })))).toBe(401)
    expect(statusOf(() => extractBlossomAuth(header({ tags: "t" })))).toBe(401)
    expect(statusOf(() => extractBlossomAuth(`Nostr ${btoa("{not json")}`))).toBe(401)
  })

  test("decodes base64url and padded base64", () => {
    const event = sign(uploadTags(X))
    expect(extractBlossomAuth(header(event))).toEqual(event)
    expect(extractBlossomAuth(`Nostr ${btoa(JSON.stringify(event))}`)).toEqual(event)
  })

  test("keeps the original loose acceptance: only tags is checked", () => {
    expect(extractBlossomAuth(header({ tags: [] }))).toEqual({ tags: [] })
  })
})
