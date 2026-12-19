import { describe, test, expect } from "vite-plus/test"
import { finalizeEvent, generateSecretKey, getPublicKey, type Event } from "../../../wrappers/pure.js"
import {
  MediaError,
  extractBlossomAuth,
  handleMediaRequest,
  parseByteRange,
  validateImetaTags,
  verifyBlossomAuthEvent,
  type MediaBucket,
  UploadLimiter,
  UPLOAD_MAX_IN_FLIGHT,
  UPLOAD_RATE_LIMIT,
} from "./DoMedia.js"

const HOST = "relay.test"
const NOW = 1_800_000_000

const hex = async (bytes: Uint8Array): Promise<string> =>
  Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)), (b) => b.toString(16).padStart(2, "0")).join("")

const sign = (tags: string[][], opts: { kind?: number; content?: string; created_at?: number } = {}): Event =>
  finalizeEvent(
    { kind: opts.kind ?? 24242, content: opts.content ?? "Upload test", created_at: opts.created_at ?? NOW, tags },
    generateSecretKey()
  )

const header = (event: Event): string => `Nostr ${btoa(JSON.stringify(event)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")}`

const uploadTags = (sha: string, extra: string[][] = []): string[][] => [
  ["t", "upload"],
  ["x", sha],
  ["expiration", String(NOW + 55)],
  ["server", HOST],
  ...extra,
]

/** In-memory R2 stand-in. */
const fakeBucket = (): MediaBucket & { store: Map<string, { data: Uint8Array; meta: Record<string, string> }> } => {
  const store = new Map<string, { data: Uint8Array; meta: Record<string, string> }>()
  return {
    store,
    head: async (key) => {
      const o = store.get(key)
      return o ? { key, size: o.data.byteLength, customMetadata: o.meta } : null
    },
    get: async (key, options) => {
      const o = store.get(key)
      if (!o) return null
      const data = options?.range ? o.data.subarray(options.range.offset, options.range.offset + options.range.length) : o.data
      return { key, size: o.data.byteLength, customMetadata: o.meta, body: new Blob([data]).stream() }
    },
    put: async (key, value, options) => {
      const data = value instanceof ArrayBuffer ? new Uint8Array(value) : new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
      store.set(key, { data: data.slice(), meta: options?.customMetadata ?? {} })
    },
    list: async (options) => ({
      objects: [...store.keys()].filter((k) => k.startsWith(options?.prefix ?? "")).slice(0, options?.limit).map((key) => ({ key })),
    }),
  }
}

const upload = (bucket: MediaBucket, body: Uint8Array, auth: Event | undefined, sha: string | undefined, path = "/upload", maxBytes?: number) => {
  const headers: Record<string, string> = {}
  if (auth) headers.authorization = header(auth)
  if (sha) headers["x-sha-256"] = sha
  return handleMediaRequest(
    new Request(`http://${HOST}${path}`, { method: "PUT", headers, body }),
    new URL(`http://${HOST}${path}`),
    bucket,
    { extraHeaders: {}, nowSec: NOW, ...(maxBytes ? { maxBytes } : {}) }
  )
}

const read = (bucket: MediaBucket, path: string, auth: Event | undefined, init: RequestInit = {}) => {
  const headers = new Headers(init.headers)
  if (auth) headers.set("authorization", header(auth))
  return handleMediaRequest(
    new Request(`http://${HOST}${path}`, { ...init, headers }),
    new URL(`http://${HOST}${path}`),
    bucket,
    { extraHeaders: {}, nowSec: NOW }
  )
}

const JPEG = Uint8Array.from([
  0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
  0xff, 0xc0, 0x00, 0x0b, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00, 0xff, 0xda, 0x00, 0x08, 0x01, 0x01,
  0x00, 0x00, 0x3f, 0x00, 0x7b, 0xff, 0xd9,
])

describe("verifyBlossomAuthEvent", () => {
  const ok = (e: Event) => verifyBlossomAuthEvent(e, "upload", HOST, NOW)
  const x = "a".repeat(64)

  test("accepts a signed, fresh upload proof", () => {
    expect(() => ok(sign(uploadTags(x)))).not.toThrow()
  })

  test.each([
    ["wrong kind", () => sign(uploadTags(x), { kind: 1 })],
    ["empty content", () => sign(uploadTags(x), { content: "  " })],
    ["missing t tag", () => sign(uploadTags(x).filter((t) => t[0] !== "t"))],
    ["wrong verb", () => sign(uploadTags(x).map((t) => (t[0] === "t" ? ["t", "get"] : t)))],
    ["missing expiration", () => sign(uploadTags(x).filter((t) => t[0] !== "expiration"))],
    ["expired", () => sign(uploadTags(x).map((t) => (t[0] === "expiration" ? ["expiration", String(NOW - 1)] : t)))],
    ["stale created_at", () => sign(uploadTags(x), { created_at: NOW - 3601 })],
    ["future created_at", () => sign(uploadTags(x), { created_at: NOW + 60 })],
    ["server mismatch", () => sign(uploadTags(x).map((t) => (t[0] === "server" ? ["server", "evil.example"] : t)))],
    ["tampered signature", () => ({ ...JSON.parse(JSON.stringify(sign(uploadTags(x)))), content: "tampered" }) as Event],
  ])("rejects %s with 401", (_name, make) => {
    expect(() => ok(make())).toThrow(MediaError)
    try {
      ok(make())
    } catch (e) {
      expect((e as MediaError).status).toBe(401)
    }
  })

  test("a server tag is optional but binds when present", () => {
    expect(() => ok(sign(uploadTags(x).filter((t) => t[0] !== "server")))).not.toThrow()
  })
})

describe("extractBlossomAuth", () => {
  test("rejects a missing header, another scheme and bad base64", () => {
    expect(() => extractBlossomAuth(null)).toThrow(MediaError)
    expect(() => extractBlossomAuth("Bearer abc")).toThrow(MediaError)
    expect(() => extractBlossomAuth("Nostr !!!")).toThrow(MediaError)
  })
})

describe("PUT /upload", () => {
  test("stores a JPEG and answers a Buzz BlobDescriptor", async () => {
    const bucket = fakeBucket()
    const sha = await hex(JPEG)
    const res = await upload(bucket, JPEG, sign(uploadTags(sha)), sha)
    expect(res.status).toBe(200)
    const body = (await res.json()) as Record<string, unknown>
    expect(body).toMatchObject({ sha256: sha, size: JPEG.length, type: "image/jpeg", uploaded: NOW, dim: "1x1" })
    expect(body.url).toBe(`http://${HOST}/media/${sha}.jpg`)
    expect(bucket.store.has(`${sha}.jpg`)).toBe(true)
  })

  test("rejects a body that does not hash to the signed x tag (hash mismatch)", async () => {
    const bucket = fakeBucket()
    const wrong = "f".repeat(64)
    const res = await upload(bucket, JPEG, sign(uploadTags(wrong)), wrong)
    expect(res.status).toBe(401)
    expect(bucket.store.size).toBe(0)
  })

  test("rejects when X-SHA-256 is right but the signed x tag names other bytes", async () => {
    const bucket = fakeBucket()
    const sha = await hex(JPEG)
    const res = await upload(bucket, JPEG, sign(uploadTags("e".repeat(64))), sha)
    expect(res.status).toBe(401)
    expect(bucket.store.size).toBe(0)
  })

  test("rejects a missing X-SHA-256 header and a missing Authorization header", async () => {
    const bucket = fakeBucket()
    const sha = await hex(JPEG)
    expect((await upload(bucket, JPEG, sign(uploadTags(sha)), undefined)).status).toBe(401)
    expect((await upload(bucket, JPEG, undefined, sha)).status).toBe(401)
  })

  test("caps the body while reading, with no Content-Length to trust", async () => {
    const bucket = fakeBucket()
    const big = new Uint8Array(2048).fill(7)
    const sha = await hex(big)
    const stream = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(big.subarray(0, 1024))
        c.enqueue(big.subarray(1024))
        c.close()
      },
    })
    const res = await handleMediaRequest(
      new Request(`http://${HOST}/upload`, {
        method: "PUT",
        headers: { authorization: header(sign(uploadTags(sha))), "x-sha-256": sha },
        body: stream,
        duplex: "half",
      } as RequestInit),
      new URL(`http://${HOST}/upload`),
      bucket,
      { extraHeaders: {}, nowSec: NOW, maxBytes: 1500 }
    )
    expect(res.status).toBe(413)
    expect(bucket.store.size).toBe(0)
  })

  test("files without a signature are opaque downloads; the legacy route refuses them", async () => {
    const bucket = fakeBucket()
    const text = new TextEncoder().encode("hello world")
    const sha = await hex(text)
    const ok = await upload(bucket, text, sign(uploadTags(sha)), sha)
    expect(((await ok.json()) as { type: string }).type).toBe("application/octet-stream")
    expect((await upload(bucket, text, sign(uploadTags(sha)), sha, "/media/upload")).status).toBe(415)
  })

  test("refuses recognized audio and executables", async () => {
    const bucket = fakeBucket()
    for (const body of [new TextEncoder().encode("ID3\x04\x00\x00\x00\x00\x00\x00"), Uint8Array.from([0x4d, 0x5a, 0x90, 0])]) {
      const sha = await hex(body)
      expect((await upload(bucket, body, sign(uploadTags(sha)), sha)).status).toBe(415)
    }
  })

  test("refuses a JPEG that carries EXIF metadata", async () => {
    const bucket = fakeBucket()
    const withExif = Uint8Array.from([0xff, 0xd8, 0xff, 0xe1, 0x00, 0x04, 0x45, 0x78, 0xff, 0xd9])
    const sha = await hex(withExif)
    expect((await upload(bucket, withExif, sign(uploadTags(sha)), sha)).status).toBe(422)
  })

  test("answers 501 when no R2 bucket is bound", async () => {
    const res = await handleMediaRequest(
      new Request(`http://${HOST}/upload`, { method: "PUT" }),
      new URL(`http://${HOST}/upload`),
      undefined,
      { extraHeaders: {} }
    )
    expect(res.status).toBe(501)
  })
})

describe("GET /media", () => {
  const getTags = (sha: string): string[][] => [["t", "get"], ["x", sha], ["expiration", String(NOW + 55)], ["server", HOST]]

  test("round-trips bytes with inert headers, supports HEAD, ranges and 416", async () => {
    const bucket = fakeBucket()
    const html = new TextEncoder().encode("<!DOCTYPE html><html><body>x</body></html>")
    const sha = await hex(html)
    await upload(bucket, html, sign(uploadTags(sha)), sha)
    const auth = sign(getTags(sha), { content: "Get test" })

    const res = await read(bucket, `/media/${sha}.html`, auth)
    expect(res.status).toBe(200)
    expect(res.headers.get("content-type")).toBe("text/html")
    expect(res.headers.get("content-disposition")).toBe("attachment")
    expect(res.headers.get("x-content-type-options")).toBe("nosniff")
    expect(res.headers.get("content-security-policy")).toBe("default-src 'none'")
    expect(new Uint8Array(await res.arrayBuffer())).toEqual(html)

    expect((await read(bucket, `/media/${sha}`, auth, { method: "HEAD" })).status).toBe(200)
    expect((await read(bucket, `/media/${sha}.pdf`, auth)).status).toBe(404)

    const part = await read(bucket, `/media/${sha}.html`, auth, { headers: { range: "bytes=0-9" } })
    expect(part.status).toBe(206)
    expect(part.headers.get("content-range")).toBe(`bytes 0-9/${html.length}`)
    expect(new Uint8Array(await part.arrayBuffer())).toEqual(html.subarray(0, 10))

    const past = await read(bucket, `/media/${sha}.html`, auth, { headers: { range: `bytes=${html.length + 5}-` } })
    expect(past.status).toBe(416)
  })

  test("reads need a valid proof scoped to the blob: 401 bare, 403 for another blob", async () => {
    const bucket = fakeBucket()
    const sha = await hex(JPEG)
    await upload(bucket, JPEG, sign(uploadTags(sha)), sha)
    expect((await read(bucket, `/media/${sha}.jpg`, undefined)).status).toBe(401)
    const other = sign([["t", "get"], ["x", "c".repeat(64)], ["expiration", String(NOW + 55)]])
    expect((await read(bucket, `/media/${sha}.jpg`, other)).status).toBe(403)
  })

  test("a missing blob is 404 and a thumbnail serves the stored image", async () => {
    const bucket = fakeBucket()
    const sha = await hex(JPEG)
    expect((await read(bucket, `/media/${"0".repeat(64)}.jpg`, sign(getTags("0".repeat(64))))).status).toBe(404)
    await upload(bucket, JPEG, sign(uploadTags(sha)), sha)
    expect((await read(bucket, `/media/${sha}.thumb.jpg`, sign(getTags(sha)))).status).toBe(200)
  })
})

describe("validateImetaTags", () => {
  const sha = "a".repeat(64)
  const bases = [`http://${HOST}/media`]
  const tag = (...parts: string[]): string[][] => [["imeta", ...parts]]

  test("accepts a local blob and rejects external, incomplete and mismatched tags", () => {
    const good = tag(`url http://${HOST}/media/${sha}.jpg`, "m image/jpeg", `x ${sha}`, "size 347")
    expect(validateImetaTags(good, bases)).toBeUndefined()
    expect(validateImetaTags(tag(`url https://evil.com/media/${sha}.jpg`, "m image/jpeg", `x ${sha}`, "size 1"), bases)).toMatch(/local/)
    expect(validateImetaTags(tag(`url http://${HOST}/media/${sha}.jpg`), bases)).toMatch(/must include/)
    expect(validateImetaTags(tag(`url http://${HOST}/media/${sha}.png`, "m image/jpeg", `x ${sha}`, "size 1"), bases)).toMatch(/extension/)
  })
})

describe("parseByteRange", () => {
  test("parses closed, open and suffix ranges", () => {
    expect(parseByteRange("bytes=0-99", 1000)).toEqual([0, 99])
    expect(parseByteRange("bytes=-100", 1000)).toEqual([900, 999])
    expect(parseByteRange("bytes=10-", 1000)?.[0]).toBe(10)
    expect(parseByteRange("bytes=9-3", 1000)).toBeUndefined()
  })
})

describe("upload limits", () => {
  const sk = generateSecretKey()
  const put = async (bucket: MediaBucket, limiter: UploadLimiter, text: string, key = sk, nowSec = NOW) => {
    const body = new TextEncoder().encode(text)
    const sha = await hex(body)
    const auth = finalizeEvent(
      { kind: 24242, content: "Upload test", created_at: nowSec, tags: uploadTags(sha).map((t) => (t[0] === "expiration" ? ["expiration", String(nowSec + 55)] : t)) },
      key
    )
    return handleMediaRequest(
      new Request(`http://${HOST}/upload`, { method: "PUT", headers: { authorization: header(auth), "x-sha-256": sha }, body }),
      new URL(`http://${HOST}/upload`),
      bucket,
      { extraHeaders: {}, nowSec, limiter }
    )
  }

  test("the 31st upload in a minute is a clear 429 with Retry-After", async () => {
    const bucket = fakeBucket()
    const limiter = new UploadLimiter()
    for (let i = 0; i < UPLOAD_RATE_LIMIT; i++) expect((await put(bucket, limiter, `file ${i}`)).status).toBe(200)
    const res = await put(bucket, limiter, "one too many")
    expect(res.status).toBe(429)
    expect(res.headers.get("retry-after")).toBe("60")
    const body = (await res.json()) as { error: string; retry_after_secs: number }
    expect(body.retry_after_secs).toBe(60)
    expect(body.error).toBe("Upload limit reached: at most 30 uploads per minute per key. Try again in 60 seconds.")
  })

  test("the limit is per key and lifts as the window slides", async () => {
    const bucket = fakeBucket()
    const limiter = new UploadLimiter()
    for (let i = 0; i < UPLOAD_RATE_LIMIT; i++) await put(bucket, limiter, `file ${i}`)
    expect((await put(bucket, limiter, "other key", generateSecretKey())).status).toBe(200)
    const later = await put(bucket, limiter, "after the window", sk, NOW + 61)
    expect(later.status).toBe(200)
  })

  test("more than two uploads in flight per key is a 429; a slot frees on release", () => {
    const limiter = new UploadLimiter()
    const releases = Array.from({ length: UPLOAD_MAX_IN_FLIGHT }, () => limiter.acquire("k", NOW))
    expect(() => limiter.acquire("k", NOW)).toThrow(/at most 2 at a time/)
    expect(() => limiter.acquire("other", NOW)).not.toThrow()
    releases[0]?.()
    expect(() => limiter.acquire("k", NOW)).not.toThrow()
  })

  test("a failed upload still frees its in-flight slot", async () => {
    const bucket = fakeBucket()
    const limiter = new UploadLimiter()
    const body = new TextEncoder().encode("x")
    const sha = await hex(body)
    for (let i = 0; i < 5; i++) {
      const res = await handleMediaRequest(
        new Request(`http://${HOST}/upload`, {
          method: "PUT",
          headers: { authorization: header(finalizeEvent({ kind: 24242, content: "u", created_at: NOW, tags: uploadTags(sha) }, sk)), "x-sha-256": "0".repeat(64) },
          body,
        }),
        new URL(`http://${HOST}/upload`),
        bucket,
        { extraHeaders: {}, nowSec: NOW, limiter }
      )
      expect(res.status).toBe(401)
    }
    expect(() => limiter.acquire("k", NOW)).not.toThrow()
    const pubkey = getPublicKey(sk)
    expect(() => limiter.acquire(pubkey, NOW)).not.toThrow()
    expect(() => limiter.acquire(pubkey, NOW)).not.toThrow()
  })
})

describe("relay membership gate", () => {
  const memberKey = generateSecretKey()
  const outsiderKey = generateSecretKey()
  const members = new Set([getPublicKey(memberKey)])
  const isMember = (pubkey: string): boolean => members.has(pubkey)
  const signAs = (key: Uint8Array, tags: string[][]): Event =>
    finalizeEvent({ kind: 24242, content: "Upload test", created_at: NOW, tags }, key)
  const getTags = (sha: string): string[][] => [["t", "get"], ["x", sha], ["expiration", String(NOW + 55)], ["server", HOST]]

  const send = (
    bucket: MediaBucket,
    method: string,
    path: string,
    auth: Event | undefined,
    extra: { body?: Uint8Array; sha?: string; limiter?: UploadLimiter; gate?: boolean } = {}
  ) => {
    const headers: Record<string, string> = {}
    if (auth) headers.authorization = header(auth)
    if (extra.sha) headers["x-sha-256"] = extra.sha
    return handleMediaRequest(
      new Request(`http://${HOST}${path}`, { method, headers, ...(extra.body ? { body: extra.body } : {}) }),
      new URL(`http://${HOST}${path}`),
      bucket,
      {
        extraHeaders: { "access-control-allow-origin": "*" },
        nowSec: NOW,
        ...(extra.gate === false ? {} : { isMember }),
        ...(extra.limiter ? { limiter: extra.limiter } : {}),
      }
    )
  }

  test("member uploads; non-member is 403 on both upload routes with CORS headers", async () => {
    const bucket = fakeBucket()
    const sha = await hex(JPEG)
    const ok = await send(bucket, "PUT", "/upload", signAs(memberKey, uploadTags(sha)), { body: JPEG, sha })
    expect(ok.status).toBe(200)
    for (const path of ["/upload", "/media/upload"]) {
      const res = await send(bucket, "PUT", path, signAs(outsiderKey, uploadTags(sha)), { body: JPEG, sha })
      expect(res.status).toBe(403)
      expect(await res.json()).toEqual({ error: "relay membership required" })
      expect(res.headers.get("access-control-allow-origin")).toBe("*")
    }
  })

  test("a non-member never takes a limiter slot", async () => {
    const bucket = fakeBucket()
    const limiter = new UploadLimiter()
    const sha = await hex(JPEG)
    for (let i = 0; i < UPLOAD_RATE_LIMIT + 5; i++) {
      const res = await send(bucket, "PUT", "/upload", signAs(outsiderKey, uploadTags(sha)), { body: JPEG, sha, limiter })
      expect(res.status).toBe(403)
    }
    expect(() => limiter.acquire(getPublicKey(outsiderKey), NOW)).not.toThrow()
    const ok = await send(bucket, "PUT", "/upload", signAs(memberKey, uploadTags(sha)), { body: JPEG, sha, limiter })
    expect(ok.status).toBe(200)
  })

  test("signed reads: member 200 (GET and HEAD), non-member 403", async () => {
    const bucket = fakeBucket()
    const sha = await hex(JPEG)
    await send(bucket, "PUT", "/upload", signAs(memberKey, uploadTags(sha)), { body: JPEG, sha })
    expect((await send(bucket, "GET", `/media/${sha}`, signAs(memberKey, getTags(sha)))).status).toBe(200)
    const denied = await send(bucket, "GET", `/media/${sha}`, signAs(outsiderKey, getTags(sha)))
    expect(denied.status).toBe(403)
    expect(await denied.json()).toEqual({ error: "relay membership required" })
    expect((await send(bucket, "HEAD", `/media/${sha}`, signAs(outsiderKey, getTags(sha)))).status).toBe(403)
  })

  test("missing or invalid tokens stay 401 for any key, before the membership check", async () => {
    const bucket = fakeBucket()
    const sha = await hex(JPEG)
    expect((await send(bucket, "PUT", "/upload", undefined, { body: JPEG, sha })).status).toBe(401)
    const expired = signAs(outsiderKey, uploadTags(sha).map((t) => (t[0] === "expiration" ? ["expiration", String(NOW - 1)] : t)))
    expect((await send(bucket, "PUT", "/upload", expired, { body: JPEG, sha })).status).toBe(401)
    expect((await send(bucket, "GET", `/media/${sha}`, undefined)).status).toBe(401)
  })

  test("without a hook nothing is gated", async () => {
    const bucket = fakeBucket()
    const sha = await hex(JPEG)
    expect((await send(bucket, "PUT", "/upload", signAs(outsiderKey, uploadTags(sha)), { body: JPEG, sha, gate: false })).status).toBe(200)
    expect((await send(bucket, "GET", `/media/${sha}`, signAs(outsiderKey, getTags(sha)), { gate: false })).status).toBe(200)
  })
})
