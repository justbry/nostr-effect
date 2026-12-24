/**
 * Stage 2 handler parity (docs/2026-12-24-blossom-effect-package.md): the
 * request corpus of DoMedia.parity.test.ts (copied: that file exports no
 * helpers) through the frozen stage 0 `handleMediaRequest` of
 * `DoMedia.legacy.ts` and through blossom-effect's `toFetchHandler` over a
 * memory BlobStore, with Hooks that emulate the relay object:
 *
 * - no gate refusal (gate-only calls pass);
 * - admission from the same `isMember` function: false is
 *   Denied(403, "relay membership required");
 * - the upload rate from a fresh `UploadLimiter`, rate window only: `acquire`
 *   then release at once, which leaves only the rate count;
 * - `now` = the fixed NOW.
 *
 * After every step: status, sorted headers, body bytes, stored contents (keys,
 * bytes, metadata) and the membership calls must be identical.
 *
 * Expected differences, asserted explicitly here and nowhere else:
 * 1. Malformed auth events: legacy 500 "internal error" (JSON even on HEAD),
 *    new 401 (the stage 1 deviation).
 * 2. The per-key "2 uploads in flight" 429 no longer exists: a third
 *    concurrent upload by one key is legacy 429, new 200. The per-isolate
 *    UploadBudget replaces it (package tests cover it).
 * 3. Stage 3: every accepted upload also writes an uploader marker under
 *    `_uploads/` (BUD-12 delete). The stored contents are compared without
 *    those keys; the package's handler tests assert the markers themselves.
 */
import { sha256 } from "@noble/hashes/sha256"
import { bytesToHex } from "@noble/hashes/utils"
import { Effect, Layer } from "effect"
import { toFetchHandler } from "blossom-effect/server/fetch"
import { UnconfiguredStorage } from "blossom-effect/server"
import { Denied, Hooks, RateLimited, type AuthorizeError, type AuthorizeInput, type Authorized } from "blossom-effect/server/hooks"
import { BlobIndexFromStore } from "blossom-effect/store/index"
import { makeMemoryStore, type MemoryStore } from "blossom-effect/store/memory"
import { describe, expect, test } from "vite-plus/test"
import { finalizeEvent, getPublicKey, type Event } from "../../../wrappers/pure.js"
import { handleMediaRequest as legacyHandle, RateLimitedError, UploadLimiter, type MediaBucket } from "./DoMedia.legacy.js"
import { corpus as fixtureCorpus, jpeg, JFIF_APP0, JPEG_EXIF_APP1, mp4, PDF, png, TEXT } from "../../../../packages/blossom-effect/test/fixtures/media.js"

const HOST = "relay.test"
const BASE = `https://${HOST}`
const NOW = 1_800_000_000
const MAX_BYTES = 64 * 1024
const EXTRA: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Expose-Headers": "Content-Range, Retry-After",
}

// =============================================================================
// Keys, tokens, requests
// =============================================================================

const sk = (n: number): Uint8Array => {
  const key = new Uint8Array(32)
  key[0] = 0x01
  key[30] = (n >> 8) & 0xff
  key[31] = n & 0xff
  return key
}
const MEMBER = sk(1)
const NONMEMBER = sk(2)
const RATE = sk(3)
const NONMEMBER_PK = getPublicKey(NONMEMBER)

const shaOf = (bytes: Uint8Array): string => bytesToHex(sha256(bytes))

const b64url = (s: string): string =>
  btoa(String.fromCharCode(...new TextEncoder().encode(s))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")

const nostr = (event: unknown): string => `Nostr ${b64url(JSON.stringify(event))}`

const signed = (
  key: Uint8Array,
  tags: string[][],
  opts: { kind?: number; content?: string; created_at?: number } = {}
): Event => {
  const event = finalizeEvent(
    { kind: opts.kind ?? 24242, content: opts.content ?? "media proof", created_at: opts.created_at ?? NOW, tags },
    key
  )
  // Drop the in-memory verification cache; only the JSON travels.
  return JSON.parse(JSON.stringify(event)) as Event
}

const expiration = (at = NOW + 60): string[] => ["expiration", String(at)]
const uploadTags = (sha: string, extra: string[][] = []): string[][] => [["t", "upload"], ["x", sha], expiration(), ["server", HOST], ...extra]
const getTags = (sha: string, extra: string[][] = []): string[][] => [["t", "get"], ["x", sha], expiration(), ...extra]
const serverGetTags = (server = HOST): string[][] => [["t", "get"], ["server", server], expiration()]

const upTok = (key: Uint8Array, sha: string): string => nostr(signed(key, uploadTags(sha)))
const getTok = (key: Uint8Array, sha: string): string => nostr(signed(key, getTags(sha)))

const put = (path: string, body: Uint8Array, headers: Record<string, string>) => (): Request =>
  new Request(`${BASE}${path}`, { method: "PUT", headers, body })

const putStream = (path: string, chunks: readonly Uint8Array[], headers: Record<string, string>) => (): Request =>
  new Request(`${BASE}${path}`, {
    method: "PUT",
    headers,
    body: new ReadableStream<Uint8Array>({
      start(c) {
        for (const chunk of chunks) c.enqueue(chunk)
        c.close()
      },
    }),
    duplex: "half",
  } as RequestInit)

const read = (path: string, headers: Record<string, string>, method: "GET" | "HEAD" = "GET") => (): Request =>
  new Request(`${BASE}${path}`, { method, headers })

/** Upload `bytes` on `path` signed by `key`, with a matching X-SHA-256. */
const upload = (path: string, bytes: Uint8Array, key: Uint8Array = MEMBER, extra: Record<string, string> = {}) => {
  const sha = shaOf(bytes)
  return put(path, bytes, { authorization: upTok(key, sha), "x-sha-256": sha, ...extra })
}


// =============================================================================
// Stores and sides
// =============================================================================

interface Stored {
  data: Uint8Array
  meta: Record<string, string>
}

type FakeBucket = MediaBucket & { readonly store: Map<string, Stored> }

/** In-memory R2 stand-in for the legacy side (as in DoMedia.parity.test.ts). */
const fakeBucket = (): FakeBucket => {
  const store = new Map<string, Stored>()
  return {
    store,
    head: async (key) => {
      const o = store.get(key)
      return o ? { key, size: o.data.byteLength, customMetadata: { ...o.meta } } : null
    },
    get: async (key, options) => {
      const o = store.get(key)
      if (!o) return null
      const data = options?.range ? o.data.subarray(options.range.offset, options.range.offset + options.range.length) : o.data
      return { key, size: o.data.byteLength, customMetadata: { ...o.meta }, body: new Blob([data]).stream() }
    },
    put: async (key, value, options) => {
      const data = value instanceof ArrayBuffer ? new Uint8Array(value) : new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
      store.set(key, { data: data.slice(), meta: { ...options?.customMetadata } })
    },
    list: async (options) => ({
      objects: [...store.keys()]
        .sort()
        .filter((k) => k.startsWith(options?.prefix ?? ""))
        .slice(0, options?.limit)
        .map((key) => ({ key })),
    }),
  }
}

type Contents = Array<{ key: string; bytes: string; meta: Array<[string, string]> }>

const legacyContents = (bucket: FakeBucket): Contents =>
  [...bucket.store.entries()]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([key, { data, meta }]) => ({ key, bytes: bytesToHex(data), meta: Object.entries(meta).sort() }))

/** The new side's contents without its uploader markers (expected difference 3). */
const memoryContents = (mem: MemoryStore): Contents =>
  mem
    .snapshot()
    .filter(({ key }) => !key.startsWith("_uploads/"))
    .map(({ key, bytes, meta }) => ({ key, bytes: bytesToHex(bytes), meta: Object.entries(meta).sort() }))

interface Snapshot {
  status: number
  headers: Array<[string, string]>
  /** Body bytes, hex: the exact comparison. */
  body: string
  /** Body as UTF-8, for readable diffs only. */
  text: string
}

const snapshot = async (res: Response): Promise<Snapshot> => {
  const bytes = new Uint8Array(await res.arrayBuffer())
  return {
    status: res.status,
    headers: [...res.headers.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
    body: bytesToHex(bytes),
    text: new TextDecoder().decode(bytes),
  }
}

type Attest = { readonly tag: string | null; readonly createdAt: number }
type MemberCall = [string, Attest | undefined]

interface Side {
  readonly contents: () => Contents
  readonly calls: MemberCall[]
  /** Every Hooks.authorize input (new side only). */
  readonly authorizeCalls: AuthorizeInput[]
  run(request: Request, opts?: { bucketless?: boolean }): Promise<Response>
}

const membership = (calls: MemberCall[]) => (pubkey: string, attestation?: Attest): boolean => {
  calls.push([pubkey, attestation])
  return pubkey !== NONMEMBER_PK
}

const legacySide = (): Side => {
  const bucket = fakeBucket()
  const calls: MemberCall[] = []
  const limiter = new UploadLimiter()
  const options = { extraHeaders: { ...EXTRA }, maxBytes: MAX_BYTES, nowSec: NOW, limiter, isMember: membership(calls) }
  return {
    contents: () => legacyContents(bucket),
    calls,
    authorizeCalls: [],
    run: (request, opts) => legacyHandle(request, new URL(request.url), opts?.bucketless ? undefined : bucket, options),
  }
}

/** Hooks emulating the relay object: no gate, `isMember` admission, rate window of a fresh UploadLimiter. */
const emulatedHooks = (calls: MemberCall[], authorizeCalls: AuthorizeInput[]): Layer.Layer<Hooks> => {
  const isMember = membership(calls)
  const limiter = new UploadLimiter()
  return Layer.succeed(Hooks, {
    authorize: (input) =>
      Effect.suspend((): Effect.Effect<Authorized, AuthorizeError> => {
        authorizeCalls.push(input)
        if (input.pubkey === undefined) return Effect.succeed({ role: "open" })
        if (!isMember(input.pubkey, input.attestation)) {
          return Effect.fail(new Denied({ status: 403, message: "relay membership required" }))
        }
        if (input.verb === "upload") {
          try {
            limiter.acquire(input.pubkey, NOW)()
          } catch (error) {
            if (error instanceof RateLimitedError) {
              return Effect.fail(new RateLimited({ message: error.message, retryAfterSecs: error.retryAfterSecs }))
            }
            throw error
          }
        }
        return Effect.succeed({ role: "member" })
      }),
    now: Effect.succeed(NOW),
  })
}

const newSide = (): Side => {
  const mem = makeMemoryStore()
  const calls: MemberCall[] = []
  const authorizeCalls: AuthorizeInput[] = []
  const hooks = emulatedHooks(calls, authorizeCalls)
  const options = { extraHeaders: { ...EXTRA }, maxBytes: MAX_BYTES, tenant: (url: URL) => url.host }
  const configured = toFetchHandler(options, Layer.mergeAll(mem.layer, BlobIndexFromStore.pipe(Layer.provide(mem.layer)), hooks))
  const unconfigured = toFetchHandler({ ...options, unconfigured: true }, Layer.merge(UnconfiguredStorage, hooks))
  return {
    contents: () => memoryContents(mem),
    calls,
    authorizeCalls,
    run: (request, opts) => (opts?.bucketless ? unconfigured(request) : configured(request)),
  }
}

// =============================================================================
// Corpus
// =============================================================================

interface Step {
  readonly name: string
  readonly make: () => Request
  /** Status the new handler must answer; a function of whether the membership hook is on. */
  readonly expect?: number | ((gated: boolean) => number)
  /** Malformed auth event: legacy 500, new 401 (the documented deviation). */
  readonly malformed?: boolean
  readonly bucketless?: boolean
}

const JPEG = jpeg()
const PNG = png({ width: 3, height: 2 })
const MP4 = mp4()
const JPEG_EXIF = jpeg({ before: [JFIF_APP0, JPEG_EXIF_APP1] })
const JPEG_SHA = shaOf(JPEG)
const PDF_SHA = shaOf(PDF)
const MP4_SHA = shaOf(MP4)
const OTHER_SHA = "b".repeat(64)
const MISSING_SHA = "c".repeat(64)
const OVERSIZE = new Uint8Array(MAX_BYTES + 1).fill(0x41)
const OVERSIZE_SHA = shaOf(OVERSIZE)
const RATE_BLOB = new TextEncoder().encode("rate limited blob\n")

const steps: Step[] = []
const add = (...more: Step[]): void => void steps.push(...more)

// --- R2 not bound: 501 on every route.
add(
  { name: "501 PUT /upload", make: upload("/upload", JPEG), bucketless: true, expect: 501 },
  { name: "501 PUT /media/upload", make: upload("/media/upload", JPEG), bucketless: true, expect: 501 },
  { name: "501 GET", make: read(`/media/${JPEG_SHA}`, { authorization: getTok(MEMBER, JPEG_SHA) }), bucketless: true, expect: 501 },
  { name: "501 HEAD", make: read(`/media/${JPEG_SHA}`, {}, "HEAD"), bucketless: true, expect: 501 },
)

// --- Reads before anything is stored.
add(
  { name: "GET missing blob", make: read(`/media/${JPEG_SHA}`, { authorization: getTok(MEMBER, JPEG_SHA) }), expect: 404 },
  { name: "HEAD missing blob", make: read(`/media/${JPEG_SHA}`, { authorization: getTok(MEMBER, JPEG_SHA) }, "HEAD"), expect: 404 },
)

// --- Successful uploads on both routes, dedupe, attestation header.
add(
  { name: "upload JPEG /upload", make: upload("/upload", JPEG, MEMBER, { "x-auth-tag": '["auth","abc"]' }), expect: 200 },
  { name: "upload JPEG /media/upload (dedupe)", make: upload("/media/upload", JPEG), expect: 200 },
  { name: "upload PNG /media/upload", make: upload("/media/upload", PNG), expect: 200 },
  { name: "upload MP4 /media/upload", make: upload("/media/upload", MP4), expect: 200 },
  { name: "upload PDF /upload", make: upload("/upload", PDF), expect: 200 },
  { name: "upload PDF /media/upload is 415", make: upload("/media/upload", PDF), expect: 415 },
  { name: "upload TEXT /upload", make: upload("/upload", TEXT), expect: 200 },
  { name: "upload TEXT /media/upload is 415", make: upload("/media/upload", TEXT), expect: 415 },
  { name: "upload JPEG with EXIF is 422", make: upload("/upload", JPEG_EXIF), expect: 422 },
  { name: "upload empty body", make: upload("/upload", new Uint8Array(0)), },
  { name: "upload via chunked stream", make: putStream("/upload", [JPEG.subarray(0, 10), JPEG.subarray(10)], { authorization: upTok(MEMBER, JPEG_SHA), "x-sha-256": JPEG_SHA }), expect: 200 },
)

// --- Upload auth failures (401) on both routes.
const badUploadTokens: Array<[string, () => string]> = [
  ["no Authorization", () => ""],
  ["other scheme", () => "Bearer abc"],
  ["bad base64", () => "Nostr !!!"],
  ["not JSON", () => `Nostr ${b64url("{nope")}`],
  ["JSON without tags", () => nostr({ kind: 24242 })],
  ["expired", () => nostr(signed(MEMBER, uploadTags(JPEG_SHA).map((t) => (t[0] === "expiration" ? expiration(NOW - 1) : t))))],
  ["expiration now", () => nostr(signed(MEMBER, uploadTags(JPEG_SHA).map((t) => (t[0] === "expiration" ? expiration(NOW) : t))))],
  ["missing expiration", () => nostr(signed(MEMBER, uploadTags(JPEG_SHA).filter((t) => t[0] !== "expiration")))],
  ["future created_at", () => nostr(signed(MEMBER, uploadTags(JPEG_SHA), { created_at: NOW + 60 }))],
  ["stale created_at", () => nostr(signed(MEMBER, uploadTags(JPEG_SHA), { created_at: NOW - 3601 }))],
  ["wrong verb", () => nostr(signed(MEMBER, uploadTags(JPEG_SHA).map((t) => (t[0] === "t" ? ["t", "get"] : t))))],
  ["missing t", () => nostr(signed(MEMBER, uploadTags(JPEG_SHA).filter((t) => t[0] !== "t")))],
  ["wrong server", () => nostr(signed(MEMBER, uploadTags(JPEG_SHA).map((t) => (t[0] === "server" ? ["server", "evil.example"] : t))))],
  ["wrong kind", () => nostr(signed(MEMBER, uploadTags(JPEG_SHA), { kind: 1 }))],
  ["empty content", () => nostr(signed(MEMBER, uploadTags(JPEG_SHA), { content: " " }))],
  ["tampered content", () => nostr({ ...signed(MEMBER, uploadTags(JPEG_SHA)), content: "tampered" })],
  ["missing id and sig", () => {
    const { id: _id, sig: _sig, ...rest } = signed(MEMBER, uploadTags(JPEG_SHA))
    return nostr(rest)
  }],
]
for (const route of ["/upload", "/media/upload"]) {
  for (const [name, token] of badUploadTokens) {
    const auth = token()
    add({
      name: `401 ${route} ${name}`,
      make: put(route, JPEG, { ...(auth === "" ? {} : { authorization: auth }), "x-sha-256": JPEG_SHA }),
      expect: 401,
    })
  }
  add(
    { name: `401 ${route} missing X-SHA-256`, make: put(route, JPEG, { authorization: upTok(MEMBER, JPEG_SHA) }), expect: 401 },
    { name: `401 ${route} uppercase X-SHA-256`, make: put(route, JPEG, { authorization: upTok(MEMBER, JPEG_SHA.toUpperCase()), "x-sha-256": JPEG_SHA.toUpperCase() }), expect: 401 },
    { name: `401 ${route} X-SHA-256 does not hash the body`, make: put(route, PNG, { authorization: upTok(MEMBER, JPEG_SHA), "x-sha-256": JPEG_SHA }), expect: 401 },
    { name: `401 ${route} signed x names other bytes`, make: put(route, JPEG, { authorization: upTok(MEMBER, OTHER_SHA), "x-sha-256": JPEG_SHA }), expect: 401 },
  )
}

// --- Oversized bodies (413): declared, lying and absent Content-Length.
add(
  { name: "413 declared Content-Length", make: put("/upload", JPEG, { authorization: upTok(MEMBER, JPEG_SHA), "x-sha-256": JPEG_SHA, "content-length": String(MAX_BYTES + 1) }), expect: 413 },
  { name: "413 lying Content-Length", make: put("/upload", OVERSIZE, { authorization: upTok(MEMBER, OVERSIZE_SHA), "x-sha-256": OVERSIZE_SHA, "content-length": "10" }), expect: 413 },
  { name: "413 no Content-Length (buffer)", make: put("/upload", OVERSIZE, { authorization: upTok(MEMBER, OVERSIZE_SHA), "x-sha-256": OVERSIZE_SHA }), expect: 413 },
  { name: "413 no Content-Length (stream)", make: putStream("/media/upload", [OVERSIZE.subarray(0, 40_000), OVERSIZE.subarray(40_000)], { authorization: upTok(MEMBER, OVERSIZE_SHA), "x-sha-256": OVERSIZE_SHA }), expect: 413 },
)

// --- Membership: non-member is 403 with the hook, served without it.
add(
  { name: "non-member upload /upload", make: upload("/upload", PNG, NONMEMBER), expect: (g) => (g ? 403 : 200) },
  { name: "non-member upload /media/upload", make: upload("/media/upload", PNG, NONMEMBER, { "x-auth-tag": "tag" }), expect: (g) => (g ? 403 : 200) },
  { name: "non-member GET", make: read(`/media/${JPEG_SHA}`, { authorization: getTok(NONMEMBER, JPEG_SHA) }), expect: (g) => (g ? 403 : 200) },
  { name: "non-member HEAD", make: read(`/media/${JPEG_SHA}`, { authorization: getTok(NONMEMBER, JPEG_SHA) }, "HEAD"), expect: (g) => (g ? 403 : 200) },
  { name: "non-member bad token stays 401", make: read(`/media/${JPEG_SHA}`, { authorization: nostr(signed(NONMEMBER, getTags(JPEG_SHA), { kind: 1 })) }), expect: 401 },
  { name: "non-member out of scope", make: read(`/media/${JPEG_SHA}`, { authorization: getTok(NONMEMBER, OTHER_SHA) }), expect: 403 },
)

// --- Reads: every path shape, scope by x and by server tag.
const jpegGet = getTok(MEMBER, JPEG_SHA)
const pdfGet = getTok(MEMBER, PDF_SHA)
const serverGet = nostr(signed(MEMBER, serverGetTags()))
add(
  { name: "GET bare sha", make: read(`/media/${JPEG_SHA}`, { authorization: jpegGet }), expect: 200 },
  { name: "GET .jpg", make: read(`/media/${JPEG_SHA}.jpg`, { authorization: jpegGet, "x-auth-tag": "t" }), expect: 200 },
  { name: "GET wrong ext", make: read(`/media/${JPEG_SHA}.png`, { authorization: jpegGet }), expect: 404 },
  { name: "GET unsafe ext", make: read(`/media/${JPEG_SHA}.JPG`, { authorization: jpegGet }), expect: 404 },
  { name: "GET long ext", make: read(`/media/${JPEG_SHA}.abcdefghi`, { authorization: jpegGet }), expect: 404 },
  { name: "GET image thumb", make: read(`/media/${JPEG_SHA}.thumb.jpg`, { authorization: jpegGet }), expect: 200 },
  { name: "GET thumb.png", make: read(`/media/${JPEG_SHA}.thumb.png`, { authorization: jpegGet }), expect: 404 },
  { name: "GET four parts", make: read(`/media/${JPEG_SHA}.a.b.c`, { authorization: jpegGet }), expect: 404 },
  { name: "GET not a sha", make: read("/media/not-a-sha", {}), expect: 404 },
  { name: "GET uppercase sha", make: read(`/media/${JPEG_SHA.toUpperCase()}`, { authorization: jpegGet }), expect: 404 },
  { name: "GET PDF (attachment)", make: read(`/media/${PDF_SHA}.pdf`, { authorization: pdfGet }), expect: 200 },
  { name: "GET PDF thumb is 404", make: read(`/media/${PDF_SHA}.thumb.jpg`, { authorization: pdfGet }), expect: 404 },
  { name: "GET MP4", make: read(`/media/${MP4_SHA}.mp4`, { authorization: getTok(MEMBER, MP4_SHA) }), expect: 200 },
  { name: "GET scope by server tag (JPEG)", make: read(`/media/${JPEG_SHA}`, { authorization: serverGet }), expect: 200 },
  { name: "GET scope by server tag (PDF)", make: read(`/media/${PDF_SHA}`, { authorization: serverGet }), expect: 200 },
  { name: "GET scope by normalized server tag", make: read(`/media/${JPEG_SHA}`, { authorization: nostr(signed(MEMBER, serverGetTags("HTTPS://Relay.Test:443/"))) }), expect: 200 },
  { name: "GET wrong server tag is 401", make: read(`/media/${JPEG_SHA}`, { authorization: nostr(signed(MEMBER, serverGetTags("evil.example"))) }), expect: 401 },
  { name: "GET x for another blob is 403", make: read(`/media/${JPEG_SHA}`, { authorization: getTok(MEMBER, OTHER_SHA) }), expect: 403 },
  { name: "GET missing blob in scope", make: read(`/media/${MISSING_SHA}`, { authorization: getTok(MEMBER, MISSING_SHA) }), expect: 404 },
  { name: "GET no auth", make: read(`/media/${JPEG_SHA}`, {}), expect: 401 },
  { name: "GET upload token", make: read(`/media/${JPEG_SHA}`, { authorization: upTok(MEMBER, JPEG_SHA) }), expect: 401 },
  { name: "GET expired token", make: read(`/media/${JPEG_SHA}`, { authorization: nostr(signed(MEMBER, [["t", "get"], ["x", JPEG_SHA], expiration(NOW - 5)])) }), expect: 401 },
  { name: "GET future token", make: read(`/media/${JPEG_SHA}`, { authorization: nostr(signed(MEMBER, getTags(JPEG_SHA), { created_at: NOW + 6 })) }), expect: 401 },
  { name: "HEAD 200", make: read(`/media/${JPEG_SHA}.jpg`, { authorization: jpegGet }, "HEAD"), expect: 200 },
  { name: "HEAD with Range", make: read(`/media/${JPEG_SHA}`, { authorization: jpegGet, range: "bytes=0-3" }, "HEAD"), expect: 200 },
  { name: "HEAD 401", make: read(`/media/${JPEG_SHA}`, {}, "HEAD"), expect: 401 },
  { name: "HEAD 403", make: read(`/media/${JPEG_SHA}`, { authorization: getTok(MEMBER, OTHER_SHA) }, "HEAD"), expect: 403 },
  { name: "HEAD 404 path", make: read(`/media/${JPEG_SHA}.png`, { authorization: jpegGet }, "HEAD"), expect: 404 },
)

// --- Ranges.
const ranges: Array<[string, number]> = [
  ["bytes=0-9", 206],
  ["bytes=5-", 206],
  ["bytes=-4", 206],
  ["bytes=0-0", 206],
  ["bytes=0-999999", 206],
  ["bytes=-999999", 206],
  [`bytes=${JPEG.byteLength - 1}-`, 206],
  [`bytes=${JPEG.byteLength}-`, 416],
  ["bytes=99999-", 416],
  ["bytes=7-3", 416],
  ["bytes=-0", 416],
  ["bytes=", 416],
  ["items=0-1", 416],
  ["bytes=0-1,4-5", 200],
  ["bytes=0-1, 4-5", 200],
]
for (const [range, status] of ranges) {
  add({ name: `Range ${range}`, make: read(`/media/${JPEG_SHA}.jpg`, { authorization: jpegGet, range }), expect: status })
}

// --- Malformed auth events: legacy 500, new 401.
const base = signed(MEMBER, uploadTags(JPEG_SHA))
const malformedEvents: Array<[string, unknown]> = [
  ["only tags", { tags: [] }],
  ["kind as string", { ...base, kind: "24242" }],
  ["created_at as string", { ...base, created_at: String(NOW) }],
  ["uppercase pubkey", { ...base, pubkey: base.pubkey.toUpperCase() }],
  ["numeric tag item", { ...base, tags: [["t", "upload"], ["x", JPEG_SHA], ["expiration", NOW + 60]] }],
  ["content as number", { ...base, content: 7 }],
]
for (const [name, event] of malformedEvents) {
  add(
    { name: `malformed PUT ${name}`, make: put("/upload", JPEG, { authorization: nostr(event), "x-sha-256": JPEG_SHA }), malformed: true },
    { name: `malformed GET ${name}`, make: read(`/media/${JPEG_SHA}`, { authorization: nostr(event) }), malformed: true },
    { name: `malformed HEAD ${name}`, make: read(`/media/${JPEG_SHA}`, { authorization: nostr(event) }, "HEAD"), malformed: true },
  )
}

// --- Every media fixture on both routes (its own key, so the limiter stays clear), then read back.
fixtureCorpus().forEach(([name, bytes], i) => {
  const key = sk(100 + i)
  const sha = shaOf(bytes)
  add(
    { name: `fixture ${name} /upload`, make: upload("/upload", bytes, key) },
    { name: `fixture ${name} /media/upload`, make: upload("/media/upload", bytes, key) },
    { name: `fixture ${name} GET`, make: read(`/media/${sha}`, { authorization: getTok(key, sha) }) },
    { name: `fixture ${name} HEAD`, make: read(`/media/${sha}`, { authorization: getTok(key, sha) }, "HEAD") },
  )
})

// --- Rate limit: 30 uploads per key per minute, the 31st is 429 on either route.
for (let i = 1; i <= 31; i++) {
  add({ name: `rate upload ${i}`, make: upload("/upload", RATE_BLOB, RATE), expect: i <= 30 ? 200 : 429 })
}
add(
  { name: "rate upload 32 /media/upload", make: upload("/media/upload", RATE_BLOB, RATE), expect: 429 },
  { name: "rate: other key unaffected", make: upload("/upload", RATE_BLOB, MEMBER), expect: 200 },
  { name: "rate: reads unaffected", make: read(`/media/${shaOf(RATE_BLOB)}`, { authorization: getTok(RATE, shaOf(RATE_BLOB)) }), expect: 200 },
)

// =============================================================================
// Tests
// =============================================================================

const expectedFor = (step: Step, gated: boolean): number | undefined =>
  typeof step.expect === "function" ? step.expect(gated) : step.expect

const jsonSnapshot = (status: number, error: string): Snapshot => ({
  status,
  headers: Object.entries({ ...EXTRA, "Content-Type": "application/json" })
    .map(([k, v]): [string, string] => [k.toLowerCase(), v])
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
  body: bytesToHex(new TextEncoder().encode(JSON.stringify({ error }))),
  text: JSON.stringify({ error }),
})

describe("media handler parity: blossom-effect toFetchHandler vs DoMedia.legacy", () => {
  test("the corpus is large and covers every route", () => {
    expect(steps.length).toBe(428)
    const routes = new Set(steps.map((s) => {
      const r = s.make()
      const path = new URL(r.url).pathname
      return `${r.method} ${path.startsWith("/media/") && path !== "/media/upload" ? "/media/<sha>" : path}`
    }))
    expect([...routes].sort()).toEqual(["GET /media/<sha>", "HEAD /media/<sha>", "PUT /media/upload", "PUT /upload"])
  })

  test("byte-identical responses, stored contents and membership calls; one authorize per request", async () => {
    const legacy = legacySide()
    const next = newSide()
    const seen = new Set<number>()
    let malformed = 0
    for (const step of steps) {
      const opts = { bucketless: step.bucketless === true }
      const before = next.authorizeCalls.length
      const a = await snapshot(await legacy.run(step.make(), opts))
      const b = await snapshot(await next.run(step.make(), opts))
      seen.add(b.status)
      expect(next.authorizeCalls.length - before, `${step.name}: authorize calls`).toBe(1)
      if (step.malformed) {
        // Expected difference 1: malformed auth events, 500 -> 401.
        malformed++
        const isHead = step.make().method === "HEAD"
        expect(a, step.name).toEqual(jsonSnapshot(500, "internal error"))
        expect(b, step.name).toEqual(
          isHead
            ? { status: 401, headers: jsonSnapshot(401, "").headers.filter(([k]) => k !== "content-type"), body: "", text: "" }
            : jsonSnapshot(401, "authentication failed")
        )
      } else {
        expect(b, step.name).toEqual(a)
      }
      const want = expectedFor(step, true)
      if (want !== undefined) expect(b.status, step.name).toBe(want)
      expect(next.contents(), `${step.name}: stored contents`).toEqual(legacy.contents())
      expect(next.calls, `${step.name}: isMember calls`).toEqual(legacy.calls)
    }
    expect(malformed).toBe(18)
    for (const status of [200, 206, 401, 403, 404, 413, 415, 416, 422, 429, 501]) {
      expect(seen.has(status), `status ${status} exercised`).toBe(true)
    }
  }, 60_000)

  test("expected difference 2: the per-key 2-in-flight 429 is gone", async () => {
    const results: Array<{ responses: Snapshot[]; contents: Contents }> = []
    for (const side of [legacySide(), newSide()]) {
      const sha = shaOf(JPEG)
      const controllers: Array<ReadableStreamDefaultController<Uint8Array>> = []
      const hanging = (): Request =>
        new Request(`${BASE}/upload`, {
          method: "PUT",
          headers: { authorization: upTok(MEMBER, sha), "x-sha-256": sha },
          body: new ReadableStream<Uint8Array>({ start: (c) => void controllers.push(c) }),
          duplex: "half",
        } as RequestInit)
      const first = side.run(hanging())
      const second = side.run(hanging())
      await new Promise((r) => setTimeout(r, 10))
      const third = await snapshot(await side.run(upload("/upload", JPEG)()))
      for (const c of controllers) {
        c.enqueue(JPEG)
        c.close()
      }
      results.push({ responses: [await snapshot(await first), await snapshot(await second), third], contents: side.contents() })
    }
    const [legacy, next] = results
    expect(legacy?.responses.map((r) => r.status)).toEqual([200, 200, 429])
    expect(legacy?.responses[2]?.text).toContain("Too many uploads in progress")
    expect(next?.responses.map((r) => r.status)).toEqual([200, 200, 200])
    // Everything else agrees: the first two answers and what is stored.
    expect(next?.responses.slice(0, 2)).toEqual(legacy?.responses.slice(0, 2))
    expect(next?.responses[2]).toEqual(legacy?.responses[0])
    expect(next?.contents).toEqual(legacy?.contents)
  })
})
