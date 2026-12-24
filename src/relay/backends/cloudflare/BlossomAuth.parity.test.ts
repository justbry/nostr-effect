/**
 * Differential test: blossom-effect's Blossom auth against the frozen copy of
 * the original DO media code (`DoMedia.legacy.ts`) and nostr-effect's
 * `verifyEvent`.
 *
 * The one intended difference: nostr-effect's `verifyEvent` throws on a
 * malformed event, so the legacy `verifyBlossomAuthEvent` threw a plain Error
 * (500 "internal error" in the handler); blossom-effect returns false there and
 * answers 401 "authentication failed".
 *
 * `verifyEvent` caches its result on the event object, so every call gets a
 * fresh JSON copy.
 */
import {
  extractBlossomAuth as newExtract,
  verifyBlossomAuthEvent as newVerify,
  verifyEventSignature,
  type BlossomAuthEvent,
} from "blossom-effect/auth"
import { MediaError as NewMediaError } from "blossom-effect/errors"
import { schnorr } from "@noble/curves/secp256k1"
import { sha256 } from "@noble/hashes/sha256"
import { bytesToHex } from "@noble/hashes/utils"
import { describe, expect, test } from "vite-plus/test"
import { finalizeEvent, generateSecretKey, verifyEvent, type Event } from "../../../wrappers/pure.js"
import {
  MediaError as LegacyMediaError,
  extractBlossomAuth as legacyExtract,
  verifyBlossomAuthEvent as legacyVerify,
} from "./DoMedia.legacy.js"

const HOST = "relay.test"
const NOW = 1_800_000_000
const X = "a".repeat(64)
const KEYS = [generateSecretKey(), generateSecretKey(), generateSecretKey()]

type Json = Record<string, unknown>

const fresh = <T>(value: T): T => (value === undefined ? value : (JSON.parse(JSON.stringify(value)) as T))

const sign = (tags: string[][], opts: { kind?: number; content?: string; created_at?: number; key?: number } = {}): Json =>
  fresh(
    finalizeEvent(
      {
        kind: opts.kind ?? 24242,
        content: opts.content ?? "Upload test",
        created_at: opts.created_at ?? NOW,
        tags,
      },
      KEYS[opts.key ?? 0]!,
    ),
  ) as unknown as Json

const tags = (o: { t?: string | null; exp?: string | null; server?: string | null; x?: string | null } = {}): string[][] => {
  const out: string[][] = []
  if (o.t !== null) out.push(["t", o.t ?? "upload"])
  if (o.x !== null) out.push(["x", o.x ?? X])
  if (o.exp !== null) out.push(["expiration", o.exp ?? String(NOW + 55)])
  if (o.server !== null) out.push(["server", o.server ?? HOST])
  return out
}

const SERVERS = [
  HOST,
  "RELAY.TEST",
  "relay.test.",
  "https://relay.test",
  "http://relay.test/upload",
  "wss://Relay.Test:443/x/y",
  "relay.test:80",
  "relay.test:443",
  "relay.test:8080",
  "relay.test:4430",
  "evil.example",
  "relay.test.evil",
  "",
  "://",
  "https://",
  "/relay.test",
]
const CREATED = [-7200, -3601, -3600, -3599, -60, -1, 0, 1, 4, 5, 6, 60, 3600]
const EXPIRATIONS = [
  "",
  "0",
  "-1",
  String(NOW - 1),
  String(NOW),
  String(NOW + 1),
  String(NOW + 55),
  "soon",
  "1e3",
  ` ${NOW + 9}`,
  `${NOW + 9}abc`,
  "99999999999999999999",
]

/** Signed events: valid proofs and every single-field variation of one. */
const signedCorpus = (): Json[] => {
  const out: Json[] = [sign(tags())]
  for (const key of [1, 2]) out.push(sign(tags(), { key }))
  for (const kind of [1, 24241, 24243, 0]) out.push(sign(tags(), { kind }))
  for (const content of ["", " ", "\n\t", "x", "Get blob"]) out.push(sign(tags(), { content }))
  for (const t of ["get", "upload", "UPLOAD", "", "list", "delete"]) out.push(sign(tags({ t })))
  out.push(sign(tags({ t: null })))
  out.push(sign([["t"], ...tags({ t: null })]))
  out.push(sign([...tags(), ["t", "get"]]))
  out.push(sign([...tags(), ["t", "upload"]]))
  out.push(sign([...tags({ t: "get" }), ["t", "upload"]]))
  for (const exp of EXPIRATIONS) out.push(sign(tags({ exp })))
  out.push(sign(tags({ exp: null })))
  out.push(sign([...tags({ exp: null }), ["expiration"]]))
  out.push(sign([...tags(), ["expiration", String(NOW - 5)]]))
  for (const d of CREATED) {
    out.push(sign(tags(), { created_at: NOW + d }))
    out.push(sign(tags({ t: "get" }), { created_at: NOW + d }))
  }
  out.push(sign(tags(), { created_at: NOW + 0.5 }))
  for (const server of SERVERS) out.push(sign(tags({ server })))
  out.push(sign(tags({ server: null })))
  out.push(sign([...tags({ server: null }), ["server"]]))
  out.push(sign([...tags({ server: "evil.example" }), ["server", "https://relay.test/"]]))
  out.push(sign([...tags(), ["server", "evil.example"]]))
  out.push(sign([...tags(), ["p", "b".repeat(64)], ["client", "buzz", "extra", "values"], []]))
  out.push(sign([]))
  return out
}

/** Hash and sign `fields` as given, bypassing nostr-effect's field validation. */
const signRaw = (fields: { pubkey: string; created_at: unknown; kind: unknown; tags: unknown; content: unknown }): Json => {
  const id = bytesToHex(
    sha256(new TextEncoder().encode(JSON.stringify([0, fields.pubkey, fields.created_at, fields.kind, fields.tags, fields.content]))),
  )
  return { ...fields, id, sig: bytesToHex(schnorr.sign(id, KEYS[0]!)) }
}

const flipHex = (hex: unknown): unknown => (typeof hex === "string" && hex.length > 0 ? (hex[0] === "0" ? "1" : "0") + hex.slice(1) : hex)

/** Tampered and type-confused copies of a valid proof. */
const tamperedCorpus = (base: Json, other: Json): unknown[] => {
  const w = (patch: Json): Json => ({ ...fresh(base), ...patch })
  const without = (key: string): Json => {
    const e = fresh(base)
    delete e[key]
    return e
  }
  return [
    w({ content: "tampered" }),
    w({ kind: 1 }),
    w({ created_at: NOW + 1 }),
    w({ tags: [...(base.tags as string[][]), ["x", "c".repeat(64)]] }),
    w({ tags: [] }),
    w({ pubkey: other.pubkey }),
    w({ id: flipHex(base.id) }),
    w({ id: other.id }),
    w({ id: (base.id as string).toUpperCase() }),
    w({ sig: flipHex(base.sig) }),
    w({ sig: other.sig }),
    w({ sig: (base.sig as string).toUpperCase() }),
    w({ sig: (base.sig as string).slice(2) }),
    w({ sig: "" }),
    w({ sig: "zz".repeat(64) }),
    w({ extra: "field" }),
    // Type confusion.
    w({ kind: "24242" }),
    w({ kind: null }),
    w({ content: 1 }),
    w({ content: null }),
    w({ created_at: String(NOW) }),
    w({ created_at: null }),
    w({ pubkey: (base.pubkey as string).toUpperCase() }),
    w({ pubkey: (base.pubkey as string).slice(2) }),
    w({ pubkey: 1 }),
    w({ pubkey: null }),
    w({ tags: [["t", "upload"], "x"] }),
    w({ tags: [["expiration", NOW + 55]] }),
    w({ tags: [["t", null]] }),
    w({ tags: [[]] }),
    w({ id: 1 }),
    w({ id: null }),
    w({ sig: 1 }),
    w({ sig: null }),
    w({ sig: [] }),
    w({ sig: {} }),
    without("id"),
    without("sig"),
    without("kind"),
    without("content"),
    without("created_at"),
    without("pubkey"),
    // Correctly hashed and signed, but with fields nostr-effect refuses.
    signRaw({ ...fresh(base), pubkey: (base.pubkey as string).toUpperCase() } as never),
    signRaw({ ...fresh(base), kind: "24242" } as never),
    signRaw({ ...fresh(base), created_at: String(NOW) } as never),
    signRaw({
      ...fresh(base),
      tags: [
        ["t", "upload"],
        ["expiration", NOW + 55],
      ],
    } as never),
  ]
}

type Outcome = { ok: true } | { ok: false; media: boolean; status?: number; message: string }

const run = (f: () => unknown, MediaErrorClass: new (...args: never[]) => Error & { status: number }): Outcome => {
  try {
    f()
    return { ok: true }
  } catch (e) {
    if (e instanceof MediaErrorClass) return { ok: false, media: true, status: e.status, message: e.message }
    return { ok: false, media: false, message: String(e) }
  }
}

/** verifyEvent that reports a throw instead of raising it. */
const nostrEffectVerify = (event: unknown): boolean | "threw" => {
  try {
    return verifyEvent(fresh(event) as Event)
  } catch {
    return "threw"
  }
}

const hasTagsArray = (e: unknown): boolean => typeof e === "object" && e !== null && Array.isArray((e as { tags?: unknown }).tags)

// The legacy verifier knows only upload and get; delete is new in stage 3.
const VERBS: Array<"upload" | "get"> = ["upload", "get"]
const HOSTS = [HOST, "https://Relay.Test:443/", "other.example"]
const NOWS = [NOW - 6, NOW, NOW + 1, NOW + 55, NOW + 3600, NOW + 3601]

describe("Blossom auth parity: blossom-effect vs DoMedia.legacy / nostr-effect", () => {
  const signed = signedCorpus()
  const base = signed[0]!
  const other = sign(tags(), { key: 1, content: "other" })
  const corpus: unknown[] = [...signed, ...tamperedCorpus(base, other), null, 1, "event", [], {}]

  test("corpus is non-trivial", () => {
    expect(corpus.length).toBeGreaterThan(120)
    expect(corpus.filter((e) => nostrEffectVerify(e) === true).length).toBeGreaterThan(80)
    expect(corpus.filter((e) => nostrEffectVerify(e) === "threw").length).toBeGreaterThan(10)
  })

  test("verifyEventSignature equals verifyEvent, and is false where verifyEvent throws", () => {
    for (const event of corpus) {
      const want = nostrEffectVerify(event)
      const got = verifyEventSignature(fresh(event))
      expect({ event, got }).toEqual({ event, got: want === "threw" ? false : want })
    }
  })

  test("verifyBlossomAuthEvent agrees on every (event, verb, host, now)", () => {
    let both = 0
    let accepted = 0
    let deviations = 0
    for (const event of corpus) {
      if (!hasTagsArray(event)) continue
      const malformed = nostrEffectVerify(event) === "threw"
      for (const verb of VERBS)
        for (const host of HOSTS)
          for (const now of NOWS) {
            const legacy = run(() => legacyVerify(fresh(event) as Event, verb, host, now), LegacyMediaError)
            const next = run(() => newVerify(fresh(event) as BlossomAuthEvent, verb, host, now), NewMediaError)
            const where = { event, verb, host, now }
            if (malformed) {
              // The documented deviation: legacy threw a non-MediaError (500), new answers 401.
              expect({ where, legacy: legacy.ok ? "ok" : legacy.media }).toEqual({
                where,
                legacy: false,
              })
              expect({ where, next }).toEqual({
                where,
                next: { ok: false, media: true, status: 401, message: "authentication failed" },
              })
              deviations++
            } else {
              expect({ where, next }).toEqual({ where, next: legacy })
              if (legacy.ok) accepted++
            }
            both++
          }
    }
    expect(both).toBeGreaterThan(4000)
    expect(accepted).toBeGreaterThan(100)
    expect(deviations).toBeGreaterThan(100)
  })

  test("extractBlossomAuth agrees on headers built from the corpus and on raw headers", () => {
    const b64url = (s: string) => btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
    const headers: Array<string | null> = [
      null,
      "",
      "Nostr",
      "Nostr ",
      "nostr " + b64url(JSON.stringify(base)),
      "Bearer " + b64url(JSON.stringify(base)),
      "Nostr  " + b64url(JSON.stringify(base)),
      "Nostr !!!",
      "Nostr " + b64url("{not json"),
      "Nostr " + b64url("null"),
      "Nostr " + b64url("[]"),
      "Nostr " + b64url('{"tags":"t"}'),
      "Nostr " + b64url('{"tags":[]}'),
      "Nostr " + b64url('"string"'),
      "Nostr " + btoa(JSON.stringify(base)),
      "Nostr " + b64url(JSON.stringify(base)) + "=",
      "Nostr " + b64url(JSON.stringify(base)).slice(1),
    ]
    for (const event of corpus) {
      const json = JSON.stringify(event)
      headers.push("Nostr " + b64url(json), "Nostr " + btoa(json))
    }
    for (const h of headers) {
      const legacy = run(() => legacyExtract(h), LegacyMediaError)
      const next = run(() => newExtract(h), NewMediaError)
      expect({ h, next }).toEqual({ h, next: legacy })
      if (legacy.ok) expect(newExtract(h)).toEqual(legacyExtract(h))
    }
  })
})
