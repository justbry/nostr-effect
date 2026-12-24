/**
 * BlossomClient against the real handler, in process (spec BE-8): the
 * client's fetch is `toFetchHandler` over the memory store with scripted
 * Hooks, so every answer below is one the server actually gives. Covers the
 * round trip, what the client puts on the wire (X-SHA-256, server tag,
 * base64url), every typed error, the 429 retry, the metadata tag and the
 * rule that no request leaves the client unsigned.
 */
import { schnorr } from "@noble/curves/secp256k1"
import { sha256 } from "@noble/hashes/sha256"
import { bytesToHex } from "@noble/hashes/utils"
import { Effect, Layer } from "effect"
import { afterEach, describe, expect, test } from "vite-plus/test"
import {
  BlossomClient,
  imetaTag,
  layerBlossomClient,
  makeBlossomClient,
  type BlossomClientDeps,
  type EventTemplate,
  type SignedEvent,
  type Signer,
} from "../src/client/BlossomClient.js"
import {
  BLOSSOM_USER_SERVER_LIST_KIND,
  buildUserServerListTags,
  createUserServerListTemplate,
  parseUserServerList,
} from "../src/client/serverList.js"
import type { MetadataMode } from "../src/metadata.js"
import { toFetchHandler } from "../src/server/fetch.js"
import type { HandlerOptions } from "../src/server/handler.js"
import { Denied, Hooks, RateLimited, type AuthorizeError, type AuthorizeInput, type Authorized } from "../src/server/Hooks.js"
import { BlobIndexFromStore } from "../src/store/BlobIndex.js"
import { makeMemoryStore, type MemoryStore } from "../src/store/memory.js"
import { JFIF_APP0, JPEG_EXIF_APP1, PDF, jpeg, png } from "./fixtures/media.js"

const HOST = "relay.test"
const SERVER = `https://${HOST}`
const NOW = 1_800_000_000
const MAX_BYTES = 64 * 1024

// =============================================================================
// Signer
// =============================================================================

const keySigner = (sk: Uint8Array): Signer => {
  const pubkey = bytesToHex(schnorr.getPublicKey(sk))
  return {
    getPublicKey: async () => pubkey,
    signEvent: async (t: EventTemplate): Promise<SignedEvent> => {
      const id = bytesToHex(sha256(new TextEncoder().encode(JSON.stringify([0, pubkey, t.created_at, t.kind, t.tags, t.content]))))
      return { ...t, id, pubkey, sig: bytesToHex(schnorr.sign(id, sk)) }
    },
  }
}
const SK = Uint8Array.from({ length: 32 }, (_, i) => (i === 0 ? 3 : i === 31 ? 9 : 0))
const SIGNER = keySigner(SK)

const shaOf = (b: Uint8Array): string => bytesToHex(sha256(b))

/** Decode `Nostr <base64url>` back to the event. */
const decodeAuth = (header: string): SignedEvent => {
  const b64 = header.slice("Nostr ".length).replace(/-/g, "+").replace(/_/g, "/")
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4)
  return JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(padded), (c) => c.charCodeAt(0)))) as SignedEvent
}

// =============================================================================
// Harness: the real handler behind a recording fetch
// =============================================================================

type Script = (input: AuthorizeInput) => Effect.Effect<Authorized, AuthorizeError>
const allow: Script = () => Effect.succeed({ role: "member" })

interface Seen {
  readonly method: string
  readonly url: URL
  readonly headers: Record<string, string>
  readonly token: SignedEvent | undefined
}

interface Harness {
  readonly mem: MemoryStore
  readonly seen: Seen[]
  readonly sleeps: number[]
  readonly client: BlossomClient
  readonly deps: BlossomClientDeps
}

const harnesses: Harness[] = []

const harness = (
  opts: { script?: Script; metadataAllowed?: MetadataMode; client?: Partial<BlossomClientDeps>; signer?: Signer | null } = {}
): Harness => {
  const mem = makeMemoryStore()
  const hooks = Layer.succeed(Hooks, {
    authorize: (input) => Effect.suspend(() => (opts.script ?? allow)(input)),
    now: Effect.succeed(NOW),
  })
  const layer = Layer.mergeAll(mem.layer, BlobIndexFromStore.pipe(Layer.provide(mem.layer)), hooks)
  const options: HandlerOptions = {
    maxBytes: MAX_BYTES,
    extraHeaders: {},
    tenant: (url) => url.host,
    ...(opts.metadataAllowed === undefined ? {} : { metadataAllowed: () => opts.metadataAllowed as MetadataMode }),
  }
  const handler = toFetchHandler(options, layer)
  const seen: Seen[] = []
  const sleeps: number[] = []
  const deps: BlossomClientDeps = {
    fetch: (request) => {
      const headers = Object.fromEntries(request.headers.entries())
      const auth = headers.authorization
      seen.push({ method: request.method, url: new URL(request.url), headers, token: auth === undefined ? undefined : decodeAuth(auth) })
      return handler(request)
    },
    now: () => NOW,
    sleep: async (ms) => void sleeps.push(ms),
    ...(opts.signer === null ? {} : { signer: opts.signer ?? SIGNER }),
    ...opts.client,
  }
  const h: Harness = { mem, seen, sleeps, client: makeBlossomClient(deps), deps }
  harnesses.push(h)
  return h
}

const run = <A, E>(effect: Effect.Effect<A, E>): Promise<A> => Effect.runPromise(effect)
const fail = <A, E>(effect: Effect.Effect<A, E>): Promise<E> => Effect.runPromise(Effect.flip(effect))

// No request ever leaves the client without a signed Authorization header.
afterEach(() => {
  for (const h of harnesses.splice(0)) {
    for (const s of h.seen) {
      expect(s.headers.authorization, `${s.method} ${s.url.pathname}`).toMatch(/^Nostr [A-Za-z0-9_-]+$/)
      expect(s.token?.kind).toBe(24242)
    }
  }
})

/** The nonce tag: 16 random bytes, hex. */
const NONCE = ["nonce", expect.stringMatching(/^[0-9a-f]{32}$/)]

const JPEG = jpeg({ width: 4, height: 3 })
const JPEG_SHA = shaOf(JPEG)
const PNG = png({ width: 3, height: 2 })
const EXIF_JPEG = jpeg({ before: [JFIF_APP0, JPEG_EXIF_APP1] })

// =============================================================================
// Round trip
// =============================================================================

describe("round trip against the real handler", () => {
  test("upload, get, head, range, delete, then get is 404 and head is absent", async () => {
    const h = harness()
    const d = await run(h.client.upload(SERVER, JPEG, { mime: "image/jpeg" }))
    expect(d).toMatchObject({ url: `${SERVER}/media/${JPEG_SHA}.jpg`, sha256: JPEG_SHA, size: JPEG.length, type: "image/jpeg", uploaded: NOW })

    const got = await run(h.client.get(SERVER, JPEG_SHA))
    expect(got.bytes).toEqual(JPEG)
    expect(got.type).toBe("image/jpeg")
    expect((await run(h.client.get(SERVER, JPEG_SHA, { ext: "jpg" }))).bytes).toEqual(JPEG)

    expect(await run(h.client.head(SERVER, JPEG_SHA))).toEqual({ exists: true, size: JPEG.length, type: "image/jpeg" })

    const range = await run(h.client.getRange(SERVER, JPEG_SHA, { start: 2, end: 5 }))
    expect(range).toEqual({ bytes: JPEG.slice(2, 6), type: "image/jpeg", start: 2, end: 5, total: JPEG.length })
    const tail = await run(h.client.getRange(SERVER, JPEG_SHA, { start: JPEG.length - 3 }))
    expect(tail.bytes).toEqual(JPEG.slice(-3))
    expect(h.seen.at(-1)?.headers.range).toBe(`bytes=${JPEG.length - 3}-`)

    await run(h.client.delete(SERVER, JPEG_SHA))
    expect(h.seen.at(-1)).toMatchObject({ method: "DELETE" })
    expect(h.seen.at(-1)?.url.pathname).toBe(`/media/${JPEG_SHA}`)

    const gone = await fail(h.client.get(SERVER, JPEG_SHA))
    expect(gone._tag).toBe("BlossomNotFound")
    expect(gone).toMatchObject({ status: 404, message: "not found" })
    expect(await run(h.client.head(SERVER, JPEG_SHA))).toEqual({ exists: false })
  })

  test("a Blob uploads too, its type used as Content-Type", async () => {
    const h = harness()
    const d = await run(h.client.upload(SERVER, new Blob([PNG], { type: "image/png" })))
    expect(d.type).toBe("image/png")
    expect(h.seen[0]?.headers["content-type"]).toBe("image/png")
  })

  test("purge signs ['purge','true']: the bytes do not go to trash", async () => {
    const plain = harness()
    await run(plain.client.upload(SERVER, PNG))
    await run(plain.client.delete(SERVER, shaOf(PNG)))
    expect(plain.seen.at(-1)?.token?.tags).not.toContainEqual(["purge", "true"])
    expect(plain.mem.snapshot().some((e) => e.key.startsWith("_trash/"))).toBe(true)

    // Purge is the owner's or an admin's; the scripted host makes the signer an admin.
    const admin = harness({ script: () => Effect.succeed({ role: "admin" }) })
    await run(admin.client.upload(SERVER, PNG))
    await run(admin.client.delete(SERVER, shaOf(PNG), { purge: true }))
    expect(admin.seen.at(-1)?.token?.tags).toContainEqual(["purge", "true"])
    expect(admin.mem.snapshot().filter((e) => !e.key.startsWith("_uploads/")).map((e) => e.key)).toEqual([])
  })

  test("two deletes of the same blob in the same second have distinct token ids", async () => {
    const used = new Set<string>()
    const script: Script = (input) => {
      if (input.tokenId === undefined) return Effect.succeed({ role: "member" })
      if (used.has(input.tokenId)) return Effect.fail(new Denied({ status: 401, message: "delete token already used" }))
      used.add(input.tokenId)
      return Effect.succeed({ role: "member" })
    }
    const h = harness({ script })
    await run(h.client.upload(SERVER, PNG))
    await run(h.client.delete(SERVER, shaOf(PNG)))
    await run(h.client.upload(SERVER, PNG))
    await run(h.client.delete(SERVER, shaOf(PNG)))
    const deletes = h.seen.filter((s) => s.method === "DELETE")
    expect(deletes.map((s) => s.token?.created_at)).toEqual([NOW, NOW])
    expect(new Set(deletes.map((s) => s.token?.id)).size).toBe(2)
    expect(used.size).toBe(2)
  })

  test("route 'root' deletes at BUD-12 /<sha256>", async () => {
    const h = harness({ client: { route: "root" } })
    await run(h.client.upload(SERVER, PNG))
    await run(h.client.delete(SERVER, shaOf(PNG)))
    expect(h.seen.at(-1)?.url.pathname).toBe(`/${shaOf(PNG)}`)
  })

  test("the Layer provides the same client", async () => {
    const h = harness()
    const d = await Effect.runPromise(
      Effect.gen(function* () {
        const client = yield* BlossomClient
        return yield* client.upload(SERVER, PNG)
      }).pipe(Effect.provide(layerBlossomClient(h.deps)))
    )
    expect(d.sha256).toBe(shaOf(PNG))
  })
})

// =============================================================================
// What goes on the wire
// =============================================================================

describe("requests", () => {
  test("upload: X-SHA-256, base64url header, t/x/server/expiration/nonce tags, readable content", async () => {
    const h = harness()
    await run(h.client.upload(SERVER, JPEG))
    const [put] = h.seen
    expect(put?.method).toBe("PUT")
    expect(put?.url.pathname).toBe("/upload")
    expect(put?.headers["x-sha-256"]).toBe(JPEG_SHA)
    expect(put?.headers.authorization).toMatch(/^Nostr [A-Za-z0-9_-]+$/)
    expect(put?.headers.authorization).not.toMatch(/[+/=]/)
    const token = put?.token
    expect(token?.created_at).toBe(NOW)
    expect(token?.content).toBe(`Upload ${JPEG_SHA}`)
    expect(token?.tags).toEqual([
      ["t", "upload"],
      ["x", JPEG_SHA],
      ["server", HOST],
      ["expiration", String(NOW + 60)],
      NONCE,
    ])
  })

  test("GET and HEAD are signed t=get with the x and server tags", async () => {
    const h = harness()
    await run(h.client.upload(SERVER, JPEG))
    await run(h.client.get(SERVER, JPEG_SHA))
    await run(h.client.head(SERVER, JPEG_SHA))
    for (const s of h.seen.slice(1)) {
      expect(s.url.pathname).toBe(`/media/${JPEG_SHA}`)
      expect(s.token?.tags).toEqual([["t", "get"], ["x", JPEG_SHA], ["server", HOST], ["expiration", String(NOW + 60)], NONCE])
    }
    expect(h.seen.map((s) => s.method)).toEqual(["PUT", "GET", "HEAD"])
  })

  test("one fresh token per request: distinct ids under a fixed clock", async () => {
    const h = harness()
    await run(h.client.upload(SERVER, JPEG))
    await run(h.client.get(SERVER, JPEG_SHA))
    await run(h.client.get(SERVER, JPEG_SHA))
    expect(new Set(h.seen.map((s) => s.token?.id)).size).toBe(3)
    expect(new Set(h.seen.map((s) => s.token?.tags.find((t) => t[0] === "nonce")?.[1])).size).toBe(3)
  })

  test("delete and purge: nonce comes before the purge tag", async () => {
    const h = harness({ script: () => Effect.succeed({ role: "admin" }) })
    await run(h.client.upload(SERVER, PNG))
    await run(h.client.delete(SERVER, shaOf(PNG), { purge: true }))
    expect(h.seen.at(-1)?.token?.tags).toEqual([
      ["t", "delete"],
      ["x", shaOf(PNG)],
      ["server", HOST],
      ["expiration", String(NOW + 60)],
      NONCE,
      ["purge", "true"],
    ])
  })

  test("upload with metadata: nonce comes before the metadata tag", async () => {
    const h = harness()
    await run(h.client.upload(SERVER, PNG, { metadata: "keep" }))
    expect(h.seen[0]?.token?.tags.slice(4)).toEqual([NONCE, ["metadata", "keep"]])
  })

  test("the server URL may be a bare host, carry a trailing slash, or be a wss relay URL", async () => {
    for (const server of [HOST, `${SERVER}/`, `wss://${HOST}`]) {
      const h = harness()
      await run(h.client.upload(server, PNG))
      expect(h.seen[0]?.url.href).toBe(`${SERVER}/upload`)
      expect(h.seen[0]?.token?.tags).toContainEqual(["server", HOST])
    }
  })

  test("legacyMediaRoute PUTs /media/upload", async () => {
    const h = harness()
    await run(h.client.upload(SERVER, PNG, { legacyMediaRoute: true }))
    expect(h.seen[0]?.url.pathname).toBe("/media/upload")
  })

  test("non-ASCII token content encodes (UTF-8, not Latin-1 btoa)", async () => {
    const h = harness()
    const signer: Signer = { ...SIGNER, signEvent: (t) => SIGNER.signEvent({ ...t, content: `Téléverser ${t.content} 📷` }) }
    await run(h.client.upload(SERVER, PNG, { signer }))
    expect(h.seen[0]?.token?.content).toContain("📷")
  })
})

// =============================================================================
// No silent unsigned requests
// =============================================================================

describe("signer required", () => {
  test("no signer: every operation fails before any request", async () => {
    const h = harness({ signer: null })
    const ops = [
      h.client.upload(SERVER, PNG),
      h.client.get(SERVER, JPEG_SHA),
      h.client.head(SERVER, JPEG_SHA),
      h.client.getRange(SERVER, JPEG_SHA, { start: 0 }),
      h.client.delete(SERVER, JPEG_SHA),
    ]
    for (const op of ops) expect((await fail(op))._tag).toBe("BlossomSignerError")
    expect(h.seen).toEqual([])
  })

  test("a per-call signer works when the client has none", async () => {
    const h = harness({ signer: null })
    expect((await run(h.client.upload(SERVER, PNG, { signer: SIGNER }))).sha256).toBe(shaOf(PNG))
  })

  test("a failing or malformed signer fails; nothing is sent", async () => {
    const h = harness({ signer: null })
    const throwing: Signer = { ...SIGNER, signEvent: async () => Promise.reject(new Error("user rejected")) }
    const unsigned: Signer = { ...SIGNER, signEvent: async (t) => ({ ...t, id: "", pubkey: "", sig: "" }) }
    expect(await fail(h.client.upload(SERVER, PNG, { signer: throwing }))).toMatchObject({ _tag: "BlossomSignerError", message: "signer failed" })
    expect((await fail(h.client.get(SERVER, JPEG_SHA, { signer: unsigned })))._tag).toBe("BlossomSignerError")
    expect(h.seen).toEqual([])
  })

  test("bad input fails before any request", async () => {
    const h = harness()
    expect((await fail(h.client.get(SERVER, "nope")))._tag).toBe("BlossomInvalidInput")
    expect((await fail(h.client.get(SERVER, JPEG_SHA, { ext: "../x" })))._tag).toBe("BlossomInvalidInput")
    expect((await fail(h.client.getRange(SERVER, JPEG_SHA, { start: 5, end: 2 })))._tag).toBe("BlossomInvalidInput")
    expect((await fail(h.client.delete("http://", JPEG_SHA)))._tag).toBe("BlossomInvalidInput")
    expect(h.seen).toEqual([])
  })
})

// =============================================================================
// Typed errors from real answers
// =============================================================================

describe("typed errors", () => {
  test("401: a token the server refuses (signature over the wrong id)", async () => {
    const h = harness()
    const forged: Signer = {
      ...SIGNER,
      signEvent: async (t) => {
        const e = await SIGNER.signEvent(t)
        return { ...e, sig: bytesToHex(schnorr.sign("00".repeat(32), SK)) }
      },
    }
    const e = await fail(h.client.upload(SERVER, PNG, { signer: forged }))
    expect(e).toMatchObject({ _tag: "BlossomUnauthorized", status: 401, message: "authentication failed", method: "PUT" })
  })

  test("401: a clock an hour and more behind the server", async () => {
    const h = harness({ client: { now: () => NOW - 7200 } })
    expect((await fail(h.client.upload(SERVER, PNG)))._tag).toBe("BlossomUnauthorized")
  })

  test("403: Denied by the host's hooks, with its message", async () => {
    const h = harness({ script: () => Effect.fail(new Denied({ status: 403, message: "relay membership required" })) })
    const e = await fail(h.client.upload(SERVER, PNG))
    expect(e).toMatchObject({ _tag: "BlossomForbidden", status: 403, message: "relay membership required" })
  })

  test("404: an unknown blob", async () => {
    const h = harness()
    const e = await fail(h.client.get(SERVER, "c".repeat(64)))
    expect(e).toMatchObject({ _tag: "BlossomNotFound", status: 404 })
  })

  test("413: larger than the server's maxBytes", async () => {
    const h = harness()
    const e = await fail(h.client.upload(SERVER, new Uint8Array(MAX_BYTES + 1)))
    expect(e).toMatchObject({ _tag: "BlossomTooLarge", status: 413, message: "file too large" })
  })

  test("415: a PDF on the media-only route", async () => {
    const h = harness()
    const e = await fail(h.client.upload(SERVER, PDF, { legacyMediaRoute: true }))
    expect(e).toMatchObject({ _tag: "BlossomUnsupported", status: 415 })
    expect((e as { message: string }).message).toContain("disallowed content type")
  })

  test("422: a JPEG with EXIF on a strip server is 'metadata forbidden'", async () => {
    const h = harness()
    const e = await fail(h.client.upload(SERVER, EXIF_JPEG))
    expect(e).toMatchObject({ _tag: "BlossomUnprocessable", status: 422, message: "metadata forbidden" })
  })

  test("HEAD refusals carry the status (HEAD has no body)", async () => {
    const h = harness({ script: (i) => (i.pubkey === undefined ? allow(i) : Effect.fail(new Denied({ status: 403, message: "no" }))) })
    expect(await fail(h.client.head(SERVER, JPEG_SHA))).toMatchObject({ _tag: "BlossomForbidden", status: 403, method: "HEAD" })
  })
})

// =============================================================================
// 429
// =============================================================================

describe("429 retry", () => {
  const limitedFor = (n: number, retryAfterSecs = 7): Script => {
    let left = n
    return (input) =>
      input.pubkey !== undefined && left-- > 0
        ? Effect.fail(new RateLimited({ message: "slow down", retryAfterSecs }))
        : Effect.succeed({ role: "member" })
  }

  test("retried after Retry-After, re-signed, then succeeds", async () => {
    const h = harness({ script: limitedFor(2) })
    const d = await run(h.client.upload(SERVER, PNG))
    expect(d.sha256).toBe(shaOf(PNG))
    expect(h.sleeps).toEqual([7000, 7000])
    expect(h.seen).toHaveLength(3)
    expect(new Set(h.seen.map((s) => s.token?.id)).size).toBe(3)
  })

  test("exhausted: BlossomRateLimited with retryAfterSecs and the server message", async () => {
    const h = harness({ script: limitedFor(99) })
    const e = await fail(h.client.upload(SERVER, PNG))
    expect(e).toMatchObject({ _tag: "BlossomRateLimited", status: 429, message: "slow down", retryAfterSecs: 7, attempts: 3 })
    expect(h.sleeps).toEqual([7000, 7000])
    expect(h.seen).toHaveLength(3)
  })

  test("maxAttempts bounds the attempts", async () => {
    const h = harness({ script: limitedFor(99), client: { maxAttempts: 1 } })
    expect(await fail(h.client.upload(SERVER, PNG))).toMatchObject({ _tag: "BlossomRateLimited", attempts: 1 })
    expect(h.sleeps).toEqual([])
  })

  test("a Retry-After above maxRetryAfterSecs fails at once", async () => {
    const h = harness({ script: limitedFor(99, 3600) })
    expect(await fail(h.client.upload(SERVER, PNG))).toMatchObject({ _tag: "BlossomRateLimited", retryAfterSecs: 3600, attempts: 1 })
    expect(h.sleeps).toEqual([])
  })

  test("a delete retried after 429 Retry-After 0 is not refused as a reused token", async () => {
    const used = new Set<string>()
    let limited = 1
    // Like the relay object: consume the token id, refuse a repeat 401, then rate limit.
    const script: Script = (input) => {
      if (input.verb !== "delete" || input.tokenId === undefined) return Effect.succeed({ role: "member" })
      if (used.has(input.tokenId)) return Effect.fail(new Denied({ status: 401, message: "delete token already used" }))
      used.add(input.tokenId)
      return limited-- > 0 ? Effect.fail(new RateLimited({ message: "slow down", retryAfterSecs: 0 })) : Effect.succeed({ role: "member" })
    }
    const h = harness({ script })
    await run(h.client.upload(SERVER, PNG))
    await run(h.client.delete(SERVER, shaOf(PNG)))
    expect(h.sleeps).toEqual([0])
    expect(used.size).toBe(2)
  })

  test("reads are retried too", async () => {
    const h = harness()
    await run(h.client.upload(SERVER, PNG))
    const limited = harness({ script: limitedFor(1, 2) })
    limited.mem.seed(`${shaOf(PNG)}.png`, PNG, { mime: "image/png", ext: "png", size: String(PNG.length), uploaded: "1" })
    expect((await run(limited.client.get(SERVER, shaOf(PNG)))).bytes).toEqual(PNG)
    expect(limited.sleeps).toEqual([2000])
  })
})

// =============================================================================
// Metadata mode
// =============================================================================

describe("metadata mode", () => {
  test("strip (default) signs no metadata tag; keep and keep-gps sign theirs", async () => {
    const h = harness()
    await run(h.client.upload(SERVER, PNG))
    await run(h.client.upload(SERVER, PNG, { metadata: "strip" }))
    await run(h.client.upload(SERVER, PNG, { metadata: "keep" }))
    await run(h.client.upload(SERVER, PNG, { metadata: "keep-gps" }))
    const metadataTags = h.seen.map((s) => s.token?.tags.filter((t) => t[0] === "metadata"))
    expect(metadataTags).toEqual([[], [], [["metadata", "keep"]], [["metadata", "keep-gps"]]])
  })

  test("keep on a strip-only server: the EXIF JPEG is still 422", async () => {
    const h = harness()
    const e = await fail(h.client.upload(SERVER, EXIF_JPEG, { metadata: "keep" }))
    expect(e).toMatchObject({ _tag: "BlossomUnprocessable", message: "metadata forbidden" })
    expect(h.seen[0]?.token?.tags).toContainEqual(["metadata", "keep"])
  })

  // The server accepts this once the stage 4 permissive JPEG validator lands
  // (src/validate/**, another work item). Until then it still answers 422
  // "metadata forbidden"; anything else is a failure. Tighten to success only
  // when the validator is in.
  test("keep-gps on a keep-gps tenant: the token asks for keep-gps and the EXIF JPEG is accepted", async () => {
    const h = harness({ metadataAllowed: "keep-gps" })
    const result = await Effect.runPromise(h.client.upload(SERVER, EXIF_JPEG, { metadata: "keep-gps" }))
    expect(h.seen[0]?.token?.tags).toContainEqual(["metadata", "keep-gps"])
    expect(result.sha256).toBe(shaOf(EXIF_JPEG))
  })
})

// =============================================================================
// Pure helpers
// =============================================================================

describe("imetaTag", () => {
  const d = { url: `${SERVER}/media/${JPEG_SHA}.jpg`, sha256: JPEG_SHA, size: 42, type: "image/jpeg", uploaded: NOW, dim: "4x3" }

  test("url, m, x, ox, size, dim, alt", () => {
    expect(imetaTag(d, { ox: "a".repeat(64), alt: "a cat" })).toEqual([
      "imeta",
      `url ${d.url}`,
      "m image/jpeg",
      `x ${JPEG_SHA}`,
      `ox ${"a".repeat(64)}`,
      "size 42",
      "dim 4x3",
      "alt a cat",
    ])
  })

  test("no ox when not given; a dim option overrides; duration from the descriptor", () => {
    expect(imetaTag({ ...d, duration: 3 }, { dim: "8x6" })).toEqual(["imeta", `url ${d.url}`, "m image/jpeg", `x ${JPEG_SHA}`, "size 42", "dim 8x6", "duration 3"])
  })

  test("a malformed ox throws", () => {
    expect(() => imetaTag(d, { ox: "XYZ" })).toThrow(RangeError)
  })
})

describe("BUD-03 server list", () => {
  test("build, template and parse round trip", () => {
    expect(buildUserServerListTags(["https://a.test/", " https://b.test ", "", "https://a.test"])).toEqual([
      ["server", "https://a.test"],
      ["server", "https://b.test"],
    ])
    const t = createUserServerListTemplate(["https://a.test/"], NOW)
    expect(t).toEqual({ kind: BLOSSOM_USER_SERVER_LIST_KIND, created_at: NOW, content: "", tags: [["server", "https://a.test"]] })
    expect(parseUserServerList({ kind: 10063, tags: [["server", "https://a.test/"], ["server", ""], ["r", "x"]] })).toEqual(["https://a.test"])
    expect(parseUserServerList({ kind: 1, tags: [["server", "https://a.test"]] })).toEqual([])
  })
})
