/**
 * The stage 2 handler over the in-memory store with scripted Hooks: every
 * AuthorizeError mapping, the one-authorize-per-request rule, unconfigured
 * storage, the upload budget, and an upload/read round trip.
 */
import { schnorr } from "@noble/curves/secp256k1"
import { sha256 } from "@noble/hashes/sha256"
import { bytesToHex } from "@noble/hashes/utils"
import { Effect, Fiber, Layer } from "effect"
import { describe, expect, test } from "vite-plus/test"
import { BlobIndex, BlobIndexFromStore } from "../src/store/BlobIndex.js"
import { BlobStore, StoreError } from "../src/store/BlobStore.js"
import { makeMemoryStore, type MemoryStore } from "../src/store/memory.js"
import { DEFAULT_UPLOAD_BUDGET_BYTES as DEFAULT_LIMIT, UploadBudget } from "../src/server/budget.js"
import { toFetchHandler } from "../src/server/fetch.js"
import { UnconfiguredStorage, isBlossomRoute, isDeleteRoute, makeHandler, type HandlerOptions } from "../src/server/handler.js"
import {
  Denied,
  GateResponse,
  HostUnavailable,
  Hooks,
  RateLimited,
  type AuthorizeError,
  type AuthorizeInput,
  type Authorized,
} from "../src/server/Hooks.js"
import { cameraJpeg, jpeg, PDF, png } from "./fixtures/media.js"
import { sanitize } from "../src/sanitize/index.js"

const HOST = "relay.test"
const BASE = `https://${HOST}`
const NOW = 1_800_000_000
const MAX_BYTES = 64 * 1024
const EXTRA: Record<string, string> = { "Access-Control-Allow-Origin": "*" }

// =============================================================================
// Tokens and requests
// =============================================================================

const SK = Uint8Array.from({ length: 32 }, (_, i) => (i === 0 ? 1 : i === 31 ? 7 : 0))
const PUBKEY = bytesToHex(schnorr.getPublicKey(SK))
const shaOf = (b: Uint8Array): string => bytesToHex(sha256(b))

const token = (tags: string[][], opts: { kind?: number; created_at?: number } = {}): string => {
  const kind = opts.kind ?? 24242
  const created_at = opts.created_at ?? NOW - 10
  const content = "media proof"
  const id = bytesToHex(sha256(new TextEncoder().encode(JSON.stringify([0, PUBKEY, created_at, kind, tags, content]))))
  const event = { id, pubkey: PUBKEY, created_at, kind, tags, content, sig: bytesToHex(schnorr.sign(id, SK)) }
  return `Nostr ${btoa(JSON.stringify(event)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")}`
}
const exp = ["expiration", String(NOW + 600)]
const upTok = (sha: string): string => token([["t", "upload"], ["x", sha], exp])
const getTok = (sha: string): string => token([["t", "get"], ["x", sha], exp])

const JPEG = jpeg()
const JPEG_SHA = shaOf(JPEG)
const PNG = png({ width: 3, height: 2 })
const PNG_SHA = shaOf(PNG)
const PDF_SHA = shaOf(PDF)
const OTHER = "b".repeat(64)

const putReq = (bytes: Uint8Array, extra: Record<string, string> = {}, path = "/upload"): Request =>
  new Request(`${BASE}${path}`, { method: "PUT", headers: { authorization: upTok(shaOf(bytes)), "x-sha-256": shaOf(bytes), ...extra }, body: bytes })
const getReq = (path: string, headers: Record<string, string> = {}, method: "GET" | "HEAD" = "GET"): Request =>
  new Request(`${BASE}${path}`, { method, headers })
const authedGet = (sha: string, suffix = "", headers: Record<string, string> = {}, method: "GET" | "HEAD" = "GET"): Request =>
  getReq(`/media/${sha}${suffix}`, { authorization: getTok(sha), ...headers }, method)

/** A PUT whose body is a stream the test controls. */
const streamingPut = (sha: string, extra: Record<string, string> = {}) => {
  let controller!: ReadableStreamDefaultController<Uint8Array>
  const request = new Request(`${BASE}/upload`, {
    method: "PUT",
    headers: { authorization: upTok(sha), "x-sha-256": sha, ...extra },
    body: new ReadableStream<Uint8Array>({ start: (c) => void (controller = c) }),
    duplex: "half",
  } as RequestInit)
  return { request, controller }
}

// =============================================================================
// Harness
// =============================================================================

type Script = (input: AuthorizeInput) => Effect.Effect<Authorized, AuthorizeError>
const allow: Script = () => Effect.succeed({ role: "member" })

interface Harness {
  readonly mem: MemoryStore
  /** authorize inputs and storage calls, in order. */
  readonly log: Array<string | AuthorizeInput>
  readonly authorizeCalls: () => AuthorizeInput[]
  readonly fetch: (request: Request) => Promise<Response>
  readonly options: HandlerOptions
  readonly layer: Layer.Layer<BlobStore | BlobIndex | Hooks>
  now: number
}

const harness = (
  opts: {
    script?: Script
    budget?: UploadBudget
    unconfigured?: boolean
    storeOverride?: Partial<BlobStore>
    metadataAllowed?: HandlerOptions["metadataAllowed"]
  } = {}
): Harness => {
  const mem = makeMemoryStore()
  const log: Array<string | AuthorizeInput> = []
  const h = { now: NOW } as Harness
  const traced = Layer.effect(
    BlobStore,
    Effect.gen(function* () {
      const inner = yield* BlobStore
      const wrap =
        <A extends unknown[], B>(name: string, f: (...a: A) => Effect.Effect<B, StoreError>) =>
        (...a: A) =>
          Effect.andThen(
            Effect.sync(() => log.push(`${name} ${String(a[0])}`)),
            f(...a)
          )
      const s: BlobStore = { ...inner, ...opts.storeOverride }
      return {
        head: wrap("head", s.head),
        get: wrap("get", s.get),
        put: wrap("put", s.put),
        delete: wrap("delete", s.delete),
        list: wrap("list", s.list),
      }
    })
  ).pipe(Layer.provide(mem.layer))
  const hooks = Layer.succeed(Hooks, {
    authorize: (input) =>
      Effect.suspend(() => {
        log.push(input)
        return (opts.script ?? allow)(input)
      }),
    now: Effect.sync(() => h.now),
  })
  const storage = opts.unconfigured ? UnconfiguredStorage : Layer.merge(traced, BlobIndexFromStore.pipe(Layer.provide(traced)))
  const layer = Layer.merge(storage, hooks)
  const options: HandlerOptions = {
    maxBytes: MAX_BYTES,
    extraHeaders: EXTRA,
    tenant: (url) => url.host,
    ...(opts.budget === undefined ? {} : { budget: opts.budget }),
    ...(opts.unconfigured ? { unconfigured: true } : {}),
    ...(opts.metadataAllowed === undefined ? {} : { metadataAllowed: opts.metadataAllowed }),
  }
  return Object.assign(h, {
    mem,
    log,
    authorizeCalls: () => log.filter((e): e is AuthorizeInput => typeof e !== "string"),
    fetch: toFetchHandler(options, layer),
    options,
    layer,
  })
}

const body = async (res: Response): Promise<unknown> => {
  const text = await res.text()
  return text === "" ? "" : JSON.parse(text)
}
const headersOf = (res: Response): Record<string, string> => Object.fromEntries(res.headers.entries())

// =============================================================================
// AuthorizeError mappings
// =============================================================================

describe("authorize error mapping", () => {
  const gate = () => new Response("importing", { status: 503, headers: { "X-Gate": "1" } })
  const cases: Array<[string, Script, number, unknown, Record<string, string>]> = [
    ["Denied", () => Effect.fail(new Denied({ status: 403, message: "relay membership required" })), 403, { error: "relay membership required" }, {}],
    ["Denied (other status)", () => Effect.fail(new Denied({ status: 401, message: "banned" })), 401, { error: "banned" }, {}],
    [
      "RateLimited",
      () => Effect.fail(new RateLimited({ message: "slow down", retryAfterSecs: 17 })),
      429,
      { error: "slow down", retry_after_secs: 17 },
      { "retry-after": "17" },
    ],
    ["HostUnavailable", () => Effect.fail(new HostUnavailable({ cause: "down" })), 503, { error: "media authorization unavailable" }, {}],
  ]

  for (const [name, script, status, json, extraHeaders] of cases) {
    test(`${name}: PUT and GET answer ${status}, storage untouched`, async () => {
      const h = harness({ script })
      h.mem.seed(`${JPEG_SHA}.jpg`, JPEG, { mime: "image/jpeg", ext: "jpg", size: String(JPEG.length), uploaded: "1" })
      for (const req of [putReq(PNG), authedGet(JPEG_SHA)]) {
        const res = await h.fetch(req)
        expect(res.status).toBe(status)
        expect(await body(res)).toEqual(json)
        expect(headersOf(res)).toEqual({ "access-control-allow-origin": "*", "content-type": "application/json", ...extraHeaders })
      }
      expect(h.log.filter((e) => typeof e === "string")).toEqual([])
      expect(h.mem.snapshot().map((e) => e.key)).toEqual([`${JPEG_SHA}.jpg`])
    })
  }

  test("HostUnavailable on HEAD: 503 with the extra headers and no body", async () => {
    const h = harness({ script: () => Effect.fail(new HostUnavailable({ cause: "down" })) })
    const res = await h.fetch(authedGet(JPEG_SHA, "", {}, "HEAD"))
    expect(res.status).toBe(503)
    expect(await res.text()).toBe("")
    expect(headersOf(res)).toEqual({ "access-control-allow-origin": "*" })
  })

  test("GateResponse is answered verbatim, without the extra headers", async () => {
    const h = harness({ script: () => Effect.fail(new GateResponse({ response: gate() })) })
    for (const req of [putReq(PNG), authedGet(JPEG_SHA), authedGet(JPEG_SHA, "", {}, "HEAD")]) {
      const res = await h.fetch(req)
      expect(res.status).toBe(503)
      expect(await res.text()).toBe("importing")
      expect(headersOf(res)).toEqual({ "content-type": "text/plain;charset=UTF-8", "x-gate": "1" })
    }
  })

  test("full authorize carries tenant, verb, pubkey and attestation", async () => {
    const h = harness()
    await h.fetch(putReq(PNG, { "x-auth-tag": '["auth","x"]' }))
    await h.fetch(authedGet(PNG_SHA))
    expect(h.authorizeCalls()).toEqual([
      { tenant: HOST, verb: "upload", pubkey: PUBKEY, attestation: { tag: '["auth","x"]', createdAt: NOW - 10 } },
      { tenant: HOST, verb: "get", pubkey: PUBKEY, attestation: { tag: null, createdAt: NOW - 10 } },
    ])
  })
})

// =============================================================================
// One authorize per request, before storage
// =============================================================================

describe("exactly one authorize per request, always before storage", () => {
  const corpus: Array<[string, () => Request, number, boolean]> = [
    // [name, request, status, local failure (gate-only authorize)]
    ["upload PNG", () => putReq(PNG), 200, false],
    ["upload PNG again (dedup)", () => putReq(PNG), 200, false],
    ["upload PDF on /media/upload", () => putReq(PDF, {}, "/media/upload"), 415, false],
    ["upload no auth", () => new Request(`${BASE}/upload`, { method: "PUT", headers: { "x-sha-256": PNG_SHA }, body: PNG }), 401, true],
    ["upload bad scheme", () => putReq(PNG, { authorization: "Bearer x" }), 401, true],
    ["upload expired", () => putReq(PNG, { authorization: token([["t", "upload"], ["x", PNG_SHA], ["expiration", String(NOW)]]) }), 401, true],
    ["upload missing X-SHA-256", () => new Request(`${BASE}/upload`, { method: "PUT", headers: { authorization: upTok(PNG_SHA) }, body: PNG }), 401, false],
    ["upload hash mismatch", () => putReq(PNG, { "x-sha-256": JPEG_SHA, authorization: upTok(JPEG_SHA) }), 401, false],
    ["upload declared oversize", () => putReq(PNG, { "content-length": String(MAX_BYTES + 1) }), 413, false],
    ["GET stored", () => authedGet(PNG_SHA), 200, false],
    ["GET .png", () => authedGet(PNG_SHA, ".png"), 200, false],
    ["GET wrong ext", () => authedGet(PNG_SHA, ".jpg"), 404, false],
    ["GET thumb", () => authedGet(PNG_SHA, ".thumb.jpg"), 200, false],
    ["GET range", () => authedGet(PNG_SHA, "", { range: "bytes=0-3" }), 206, false],
    ["GET 416", () => authedGet(PNG_SHA, "", { range: "bytes=9999-" }), 416, false],
    ["HEAD stored", () => authedGet(PNG_SHA, "", {}, "HEAD"), 200, false],
    ["GET missing", () => authedGet(OTHER), 404, false],
    ["GET out of scope", () => getReq(`/media/${PNG_SHA}`, { authorization: getTok(OTHER) }), 403, false],
    ["GET bad path", () => getReq("/media/nope", { authorization: getTok(PNG_SHA) }), 404, true],
    ["GET no auth", () => getReq(`/media/${PNG_SHA}`), 401, true],
    ["HEAD no auth", () => getReq(`/media/${PNG_SHA}`, {}, "HEAD"), 401, true],
    ["GET upload token", () => getReq(`/media/${PNG_SHA}`, { authorization: upTok(PNG_SHA) }), 401, true],
    ["GET wrong kind", () => getReq(`/media/${PNG_SHA}`, { authorization: token([["t", "get"], ["x", PNG_SHA], exp], { kind: 1 }) }), 401, true],
    ["GET malformed event", () => getReq(`/media/${PNG_SHA}`, { authorization: `Nostr ${btoa('{"tags":[]}')}` }), 401, true],
  ]

  test("across the corpus", async () => {
    const h = harness()
    for (const [name, make, status, localFailure] of corpus) {
      h.log.length = 0
      const res = await h.fetch(make())
      await res.arrayBuffer()
      expect(res.status, name).toBe(status)
      const calls = h.authorizeCalls()
      expect(calls.length, `${name}: authorize calls`).toBe(1)
      expect(h.log[0], `${name}: authorize first`).toBe(calls[0])
      if (localFailure) expect(calls[0], name).toEqual({ tenant: HOST, verb: make().method === "PUT" ? "upload" : "get" })
      else expect(calls[0]?.pubkey, name).toBe(PUBKEY)
    }
  })

  test("a local failure authorizes gate-only and answers the local error", async () => {
    const h = harness({ script: (input) => (input.pubkey === undefined ? Effect.succeed({ role: "open" }) : Effect.die("unreachable")) })
    const res = await h.fetch(getReq(`/media/${PNG_SHA}`))
    expect(res.status).toBe(401)
    expect(await body(res)).toEqual({ error: "authentication failed" })
    expect(h.authorizeCalls()).toEqual([{ tenant: HOST, verb: "get" }])
  })

  test("on a local failure the gate's own refusal beats the local error", async () => {
    const h = harness({ script: () => Effect.fail(new GateResponse({ response: new Response("gone", { status: 404 }) })) })
    for (const req of [getReq("/media/nope"), getReq(`/media/${PNG_SHA}`), putReq(PNG, { authorization: "Bearer x" })]) {
      const res = await h.fetch(req)
      expect(res.status).toBe(404)
      expect(await res.text()).toBe("gone")
    }
    expect(h.authorizeCalls().every((c) => c.pubkey === undefined)).toBe(true)
  })

  test("on a local failure, non-gate refusals do not mask the local error", async () => {
    for (const err of [new Denied({ status: 403, message: "no" }), new RateLimited({ message: "x", retryAfterSecs: 1 }), new HostUnavailable({ cause: 1 })]) {
      const h = harness({ script: () => Effect.fail(err) })
      const res = await h.fetch(getReq(`/media/${PNG_SHA}`))
      expect(res.status, err._tag).toBe(401)
    }
  })
})

// =============================================================================
// Unconfigured storage
// =============================================================================

describe("unconfigured storage", () => {
  test("gate-only authorize, then 501 on every route (HEAD keeps the JSON body, as before)", async () => {
    const h = harness({ unconfigured: true })
    for (const req of [putReq(PNG), putReq(PNG, {}, "/media/upload"), authedGet(PNG_SHA), getReq(`/media/${PNG_SHA}`, {}, "HEAD")]) {
      h.log.length = 0
      const res = await h.fetch(req)
      expect(res.status).toBe(501)
      expect(await body(res)).toEqual({ error: "media storage is not configured" })
      expect(headersOf(res)).toEqual({ "access-control-allow-origin": "*", "content-type": "application/json" })
      expect(h.log).toEqual([{ tenant: HOST, verb: req.method === "PUT" ? "upload" : "get" }])
    }
  })

  test("the gate's refusal wins over 501", async () => {
    const h = harness({ unconfigured: true, script: () => Effect.fail(new GateResponse({ response: new Response(null, { status: 404 }) })) })
    expect((await h.fetch(authedGet(PNG_SHA))).status).toBe(404)
  })
})

// =============================================================================
// Upload budget
// =============================================================================

describe("upload budget", () => {
  test("refuses with the 429 shape while the budget is held, and releases after success", async () => {
    const budget = new UploadBudget(2 * MAX_BYTES)
    const h = harness({ budget })
    const held = streamingPut(PNG_SHA)
    const first = h.fetch(held.request)
    await new Promise((r) => setTimeout(r, 10))
    expect(budget.inFlight).toBe(2 * MAX_BYTES)

    const refused = await h.fetch(putReq(JPEG))
    expect(refused.status).toBe(429)
    expect(await body(refused)).toEqual({ error: "Server busy: too many uploads in progress. Try again in a few seconds.", retry_after_secs: 2 })
    expect(headersOf(refused)).toEqual({ "access-control-allow-origin": "*", "content-type": "application/json", "retry-after": "2" })
    // Authorize ran (once) before the budget refused; nothing was stored.
    expect(h.authorizeCalls().length).toBe(2)

    held.controller.enqueue(PNG)
    held.controller.close()
    expect((await first).status).toBe(200)
    expect(budget.inFlight).toBe(0)
    expect((await h.fetch(putReq(JPEG))).status).toBe(200)
    expect(budget.inFlight).toBe(0)
  })

  test("charges twice the declared Content-Length", async () => {
    const budget = new UploadBudget(1000)
    const h = harness({ budget })
    const held = streamingPut(PNG_SHA, { "content-length": "400" })
    const pending = h.fetch(held.request)
    await new Promise((r) => setTimeout(r, 10))
    expect(budget.inFlight).toBe(800)
    held.controller.error(new Error("client went away"))
    await pending
    expect(budget.inFlight).toBe(0)
  })

  test("released after a local MediaError inside the upload (401, 413, 415)", async () => {
    const budget = new UploadBudget(DEFAULT_LIMIT)
    const h = harness({ budget })
    const statuses = []
    statuses.push((await h.fetch(putReq(PNG, { "x-sha-256": JPEG_SHA, authorization: upTok(JPEG_SHA) }))).status)
    statuses.push((await h.fetch(putReq(new Uint8Array(MAX_BYTES + 1)))).status)
    statuses.push((await h.fetch(putReq(PDF, {}, "/media/upload"))).status)
    expect(statuses).toEqual([401, 413, 415])
    expect(budget.inFlight).toBe(0)
  })

  test("released when the body stream errors midway (500)", async () => {
    const budget = new UploadBudget(DEFAULT_LIMIT)
    const h = harness({ budget })
    const held = streamingPut(PNG_SHA)
    const pending = h.fetch(held.request)
    held.controller.enqueue(PNG.subarray(0, 4))
    await new Promise((r) => setTimeout(r, 10))
    expect(budget.inFlight).toBeGreaterThan(0)
    held.controller.error(new Error("connection reset"))
    const res = await pending
    expect(res.status).toBe(500)
    expect(await body(res)).toEqual({ error: "internal error" })
    expect(budget.inFlight).toBe(0)
    expect(h.mem.entries.size).toBe(0)
  })

  test("released when the handler is interrupted mid-upload", async () => {
    const budget = new UploadBudget(DEFAULT_LIMIT)
    const h = harness({ budget })
    const held = streamingPut(PNG_SHA)
    const fiber = Effect.runFork(Effect.provide(makeHandler(h.options)(held.request), h.layer))
    await new Promise((r) => setTimeout(r, 10))
    expect(budget.inFlight).toBe(2 * MAX_BYTES)
    await Effect.runPromise(Fiber.interrupt(fiber))
    expect(budget.inFlight).toBe(0)
  })

  test("released when the request is aborted (toFetchHandler passes the signal)", async () => {
    const budget = new UploadBudget(DEFAULT_LIMIT)
    const h = harness({ budget })
    const abort = new AbortController()
    let controller!: ReadableStreamDefaultController<Uint8Array>
    const request = new Request(`${BASE}/upload`, {
      method: "PUT",
      headers: { authorization: upTok(PNG_SHA), "x-sha-256": PNG_SHA },
      body: new ReadableStream<Uint8Array>({ start: (c) => void (controller = c) }),
      duplex: "half",
      signal: abort.signal,
    } as RequestInit)
    const pending = h.fetch(request)
    await new Promise((r) => setTimeout(r, 10))
    expect(budget.inFlight).toBe(2 * MAX_BYTES)
    abort.abort()
    await pending
    expect(budget.inFlight).toBe(0)
    void controller
  })

  test("reads never touch the budget", async () => {
    const budget = new UploadBudget(0)
    const h = harness({ budget })
    h.mem.seed(`${PNG_SHA}.png`, PNG, { mime: "image/png", ext: "png" })
    expect((await h.fetch(authedGet(PNG_SHA))).status).toBe(200)
    expect((await h.fetch(putReq(PNG))).status).toBe(429)
  })
})

// =============================================================================
// Round trip
// =============================================================================

describe("upload and read round trip", () => {
  test("upload, then GET, HEAD, ranges, thumb, ext mismatch and dedup", async () => {
    const h = harness()
    const up = await h.fetch(putReq(PNG, {}, "/media/upload"))
    expect(up.status).toBe(200)
    expect(await body(up)).toEqual({ url: `${BASE}/media/${PNG_SHA}.png`, sha256: PNG_SHA, size: PNG.length, type: "image/png", uploaded: NOW, dim: "3x2" })
    // Stage 3: the uploader marker first, then the bytes, then one head to catch a racing delete,
    // then one head of the marker to catch a racing takedown.
    const marker = `_uploads/${PNG_SHA}/${HOST}/${PUBKEY}`
    expect(h.log.filter((e) => typeof e === "string")).toEqual([`put ${marker}`, `head ${PNG_SHA}.png`, `put ${PNG_SHA}.png`, `head ${PNG_SHA}.png`, `head ${marker}`])
    expect(h.mem.snapshot()).toEqual([
      { key: `${PNG_SHA}.png`, bytes: PNG, meta: { mime: "image/png", ext: "png", size: String(PNG.length), uploaded: String(NOW), dim: "3x2" } },
      { key: marker, bytes: new Uint8Array(0), meta: { uploaded: String(NOW) } },
    ])

    const get = await h.fetch(authedGet(PNG_SHA))
    expect(get.status).toBe(200)
    expect(new Uint8Array(await get.arrayBuffer())).toEqual(PNG)
    expect(headersOf(get)).toEqual({
      "access-control-allow-origin": "*",
      "accept-ranges": "bytes",
      "cache-control": "private, max-age=31536000, immutable",
      "content-disposition": "inline",
      "content-length": String(PNG.length),
      "content-security-policy": "default-src 'none'",
      "content-type": "image/png",
      "x-content-type-options": "nosniff",
    })

    const head = await h.fetch(authedGet(PNG_SHA, ".png", {}, "HEAD"))
    expect(head.status).toBe(200)
    expect(await head.text()).toBe("")
    expect(head.headers.get("content-length")).toBe(String(PNG.length))

    for (const [range, start, end] of [["bytes=0-3", 0, 3], ["bytes=5-9", 5, 9], ["bytes=-4", PNG.length - 4, PNG.length - 1]] as const) {
      const part = await h.fetch(authedGet(PNG_SHA, "", { range }))
      expect(part.status, range).toBe(206)
      expect(part.headers.get("content-range")).toBe(`bytes ${start}-${end}/${PNG.length}`)
      expect(part.headers.get("content-length")).toBe(String(end - start + 1))
      expect(new Uint8Array(await part.arrayBuffer())).toEqual(PNG.subarray(start, end + 1))
    }
    const bad = await h.fetch(authedGet(PNG_SHA, "", { range: `bytes=${PNG.length}-` }))
    expect(bad.status).toBe(416)
    expect(await bad.text()).toBe("")
    expect(headersOf(bad)).toEqual({ "access-control-allow-origin": "*", "content-range": `bytes */${PNG.length}` })

    expect((await h.fetch(authedGet(PNG_SHA, ".thumb.jpg"))).status).toBe(200)
    const mismatch = await h.fetch(authedGet(PNG_SHA, ".jpg"))
    expect(mismatch.status).toBe(404)
    expect(await body(mismatch)).toEqual({ error: "not found" })

    // Dedup: a later upload of the same bytes answers the stored descriptor and
    // writes only the uploader's marker again (and heads it for a racing takedown).
    h.now = NOW + 100
    h.log.length = 0
    const again = await h.fetch(putReq(PNG))
    expect(((await body(again)) as { uploaded: number }).uploaded).toBe(NOW)
    expect(h.log.filter((e) => typeof e === "string")).toEqual([`put ${marker}`, `head ${PNG_SHA}.png`, `head ${marker}`])
  })

  test("a non-image thumb is 404; a PDF is served as an attachment", async () => {
    const h = harness()
    expect((await h.fetch(putReq(PDF))).status).toBe(200)
    expect((await h.fetch(authedGet(PDF_SHA, ".thumb.jpg"))).status).toBe(404)
    const res = await h.fetch(authedGet(PDF_SHA, ".pdf"))
    expect(res.headers.get("content-disposition")).toBe("attachment")
  })

  test("reads resolve through the index: list then head, then get", async () => {
    const h = harness()
    h.mem.seed(`${JPEG_SHA}.jpg`, JPEG, { mime: "image/jpeg", ext: "jpg" })
    h.log.length = 0
    await (await h.fetch(authedGet(JPEG_SHA, "", { range: "bytes=0-1" }))).arrayBuffer()
    expect(h.log.slice(1)).toEqual([`list ${JPEG_SHA}.`, `head ${JPEG_SHA}.jpg`, `get ${JPEG_SHA}.jpg`])
  })

  test("a StoreError is 500 internal error (JSON even on HEAD, as before)", async () => {
    const h = harness({ storeOverride: { list: () => Effect.fail(new StoreError({ cause: "r2 down" })) } })
    for (const method of ["GET", "HEAD"] as const) {
      const res = await h.fetch(authedGet(JPEG_SHA, "", {}, method))
      expect(res.status).toBe(500)
      expect(await body(res)).toEqual({ error: "internal error" })
    }
  })

  test("a defect in a hook is 500 internal error", async () => {
    const h = harness({ script: () => Effect.die(new Error("bug")) })
    const res = await h.fetch(authedGet(JPEG_SHA))
    expect(res.status).toBe(500)
    expect(await body(res)).toEqual({ error: "internal error" })
  })
})

// =============================================================================
// Delete (BUD-12, stage 3)
// =============================================================================

const OTHER_HOST = "other.test"
const SK2 = Uint8Array.from({ length: 32 }, (_, i) => (i === 0 ? 2 : i === 31 ? 9 : 0))
const PUBKEY2 = bytesToHex(schnorr.getPublicKey(SK2))

const signed = (sk: Uint8Array, tags: string[][], created_at = NOW - 10): { header: string; id: string } => {
  const pubkey = bytesToHex(schnorr.getPublicKey(sk))
  const content = "delete proof"
  const id = bytesToHex(sha256(new TextEncoder().encode(JSON.stringify([0, pubkey, created_at, 24242, tags, content]))))
  const event = { id, pubkey, created_at, kind: 24242, tags, content, sig: bytesToHex(schnorr.sign(id, sk)) }
  return { header: `Nostr ${btoa(JSON.stringify(event)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")}`, id }
}
const delTok = (sha: string, opts: { sk?: Uint8Array; extra?: string[][] } = {}) =>
  signed(opts.sk ?? SK, [["t", "delete"], ["x", sha], exp, ...(opts.extra ?? [])])
const delReq = (path: string, header?: string, host = HOST): Request =>
  new Request(`https://${host}${path}`, { method: "DELETE", headers: header === undefined ? {} : { authorization: header } })
const putAs = (bytes: Uint8Array, sk: Uint8Array, host = HOST): Request => {
  const sha = shaOf(bytes)
  return new Request(`https://${host}/upload`, {
    method: "PUT",
    headers: { authorization: signed(sk, [["t", "upload"], ["x", sha], exp]).header, "x-sha-256": sha },
    body: bytes,
  })
}
const markerOf = (sha: string, host: string, pubkey: string): string => `_uploads/${sha}/${host}/${pubkey}`
const keysOf = (h: Harness): string[] => h.mem.snapshot().map((e) => e.key)
/** Scripted roles by pubkey; anyone else is a member. */
const roles =
  (byPubkey: Record<string, Authorized["role"]>): Script =>
  (input) =>
    Effect.succeed({ role: (input.pubkey !== undefined ? byPubkey[input.pubkey] : undefined) ?? "member" })

describe("delete: routes", () => {
  test("DELETE /<sha>[.ext] and /media/<sha>[.ext] are delete routes; GET/PUT and other paths are not", () => {
    expect(isDeleteRoute("DELETE", `/${PNG_SHA}`)).toBe(true)
    expect(isDeleteRoute("DELETE", `/${PNG_SHA}.png`)).toBe(true)
    expect(isDeleteRoute("DELETE", `/media/${PNG_SHA}.png`)).toBe(true)
    expect(isDeleteRoute("DELETE", "/upload")).toBe(false)
    expect(isDeleteRoute("DELETE", `/${PNG_SHA}x`)).toBe(false)
    expect(isDeleteRoute("GET", `/${PNG_SHA}`)).toBe(false)
    expect(isBlossomRoute("GET", `/${PNG_SHA}`)).toBe(false)
    expect(isBlossomRoute("DELETE", `/${PNG_SHA}`)).toBe(true)
    expect(isBlossomRoute("PUT", "/upload")).toBe(true)
  })
})

describe("delete: policy", () => {
  test("the uploader deletes: marker gone, bytes moved to _trash/ with their metadata, GET is 404", async () => {
    const h = harness()
    expect((await h.fetch(putAs(PNG, SK))).status).toBe(200)
    const tok = delTok(PNG_SHA)
    h.log.length = 0
    h.now = NOW + 5
    const res = await h.fetch(delReq(`/${PNG_SHA}`, tok.header))
    expect(res.status).toBe(204)
    expect(await res.text()).toBe("")
    expect(headersOf(res)).toEqual({ "access-control-allow-origin": "*" })
    expect(h.authorizeCalls()).toEqual([
      { tenant: HOST, verb: "delete", pubkey: PUBKEY, attestation: { tag: null, createdAt: NOW - 10 }, tokenId: tok.id },
    ])
    expect(h.mem.snapshot()).toEqual([
      {
        key: `_trash/${PNG_SHA}.png`,
        bytes: PNG,
        meta: { mime: "image/png", ext: "png", size: String(PNG.length), uploaded: String(NOW), dim: "3x2", trashed: String(NOW + 5) },
      },
    ])
    expect((await h.fetch(authedGet(PNG_SHA))).status).toBe(404)
  })

  test("/media/<sha>.<ext> deletes too; a wrong ext or a thumb path is 404 and changes nothing", async () => {
    const h = harness()
    await h.fetch(putAs(PNG, SK))
    const before = h.mem.snapshot()
    expect((await h.fetch(delReq(`/media/${PNG_SHA}.jpg`, delTok(PNG_SHA).header))).status).toBe(404)
    expect((await h.fetch(delReq(`/media/${PNG_SHA}.thumb.jpg`, delTok(PNG_SHA).header))).status).toBe(404)
    expect(h.mem.snapshot()).toEqual(before)
    expect((await h.fetch(delReq(`/media/${PNG_SHA}.png`, delTok(PNG_SHA).header))).status).toBe(204)
    expect(keysOf(h)).toEqual([`_trash/${PNG_SHA}.png`])
  })

  test("a blob nobody stored is 404", async () => {
    const h = harness()
    const res = await h.fetch(delReq(`/${OTHER}`, delTok(OTHER).header))
    expect(res.status).toBe(404)
    expect(await body(res)).toEqual({ error: "not found" })
  })

  test("two uploaders: the first delete keeps the bytes, the second trashes them", async () => {
    const h = harness()
    await h.fetch(putAs(PNG, SK))
    await h.fetch(putAs(PNG, SK2))
    expect((await h.fetch(delReq(`/${PNG_SHA}`, delTok(PNG_SHA).header))).status).toBe(204)
    expect(keysOf(h)).toEqual([`${PNG_SHA}.png`, markerOf(PNG_SHA, HOST, PUBKEY2)])
    expect((await h.fetch(authedGet(PNG_SHA))).status).toBe(200)
    expect((await h.fetch(delReq(`/${PNG_SHA}`, delTok(PNG_SHA, { sk: SK2 }).header))).status).toBe(204)
    expect(keysOf(h)).toEqual([`_trash/${PNG_SHA}.png`])
  })

  test("a member who did not upload is refused 403 and nothing changes", async () => {
    const h = harness()
    await h.fetch(putAs(PNG, SK))
    const before = h.mem.snapshot()
    const res = await h.fetch(delReq(`/${PNG_SHA}`, delTok(PNG_SHA, { sk: SK2 }).header))
    expect(res.status).toBe(403)
    expect(await body(res)).toEqual({ error: "not allowed by server policy" })
    expect(h.mem.snapshot()).toEqual(before)
  })

  test("a blob from before markers existed: a member is refused, an admin takes it down", async () => {
    const h = harness({ script: roles({ [PUBKEY2]: "admin" }) })
    h.mem.seed(`${PNG_SHA}.png`, PNG, { mime: "image/png", ext: "png" })
    expect((await h.fetch(delReq(`/${PNG_SHA}`, delTok(PNG_SHA).header))).status).toBe(403)
    expect((await h.fetch(delReq(`/${PNG_SHA}`, delTok(PNG_SHA, { sk: SK2 }).header))).status).toBe(204)
    expect(keysOf(h)).toEqual([`_trash/${PNG_SHA}.png`])
  })

  test("a blob without metadata is still taken down (it is listed, not resolved through the index)", async () => {
    const h = harness({ script: roles({ [PUBKEY2]: "owner" }) })
    h.mem.seed(`${PNG_SHA}.png`, PNG, {})
    expect((await h.fetch(delReq(`/${PNG_SHA}`, delTok(PNG_SHA, { sk: SK2 }).header))).status).toBe(204)
    expect(keysOf(h)).toEqual([`_trash/${PNG_SHA}.png`])
  })

  test("takedown removes every marker of this tenant, not another tenant's; shared bytes stay", async () => {
    const SK3 = Uint8Array.from({ length: 32 }, (_, i) => (i === 0 ? 3 : 0))
    const PUBKEY3 = bytesToHex(schnorr.getPublicKey(SK3))
    const h = harness({ script: roles({ [PUBKEY3]: "admin" }) })
    await h.fetch(putAs(PNG, SK))
    await h.fetch(putAs(PNG, SK2))
    await h.fetch(putAs(PNG, SK, OTHER_HOST))
    expect((await h.fetch(delReq(`/${PNG_SHA}`, delTok(PNG_SHA, { sk: SK3 }).header))).status).toBe(204)
    expect(keysOf(h)).toEqual([`${PNG_SHA}.png`, markerOf(PNG_SHA, OTHER_HOST, PUBKEY)])
    // The other tenant's uploader deletes last: now the bytes go.
    expect((await h.fetch(delReq(`/${PNG_SHA}`, delTok(PNG_SHA).header, OTHER_HOST))).status).toBe(204)
    expect(keysOf(h)).toEqual([`_trash/${PNG_SHA}.png`])
  })

  test("an uploader's delete in one tenant does not touch the bytes another tenant holds", async () => {
    const h = harness()
    await h.fetch(putAs(PNG, SK))
    await h.fetch(putAs(PNG, SK2, OTHER_HOST))
    expect((await h.fetch(delReq(`/${PNG_SHA}`, delTok(PNG_SHA).header))).status).toBe(204)
    expect(keysOf(h)).toEqual([`${PNG_SHA}.png`, markerOf(PNG_SHA, OTHER_HOST, PUBKEY2)])
  })

  test("an admin who uploaded deletes only their own marker unless they purge", async () => {
    const h = harness({ script: roles({ [PUBKEY]: "admin" }) })
    await h.fetch(putAs(PNG, SK))
    await h.fetch(putAs(PNG, SK2))
    expect((await h.fetch(delReq(`/${PNG_SHA}`, delTok(PNG_SHA).header))).status).toBe(204)
    expect(keysOf(h)).toEqual([`${PNG_SHA}.png`, markerOf(PNG_SHA, HOST, PUBKEY2)])
  })
})

describe("delete: hard purge", () => {
  const purge = [["purge", "true"]]

  test("a member's purge is refused even for their own upload", async () => {
    const h = harness()
    await h.fetch(putAs(PNG, SK))
    const before = h.mem.snapshot()
    expect((await h.fetch(delReq(`/${PNG_SHA}`, delTok(PNG_SHA, { extra: purge }).header))).status).toBe(403)
    expect(h.mem.snapshot()).toEqual(before)
  })

  test("an admin's purge skips _trash/ and removes an earlier trashed copy", async () => {
    const h = harness({ script: roles({ [PUBKEY2]: "admin" }) })
    await h.fetch(putAs(PNG, SK))
    h.mem.seed(`_trash/${PNG_SHA}.png`, PNG, { mime: "image/png" })
    expect((await h.fetch(delReq(`/${PNG_SHA}`, delTok(PNG_SHA, { sk: SK2, extra: purge }).header))).status).toBe(204)
    expect(keysOf(h)).toEqual([])
  })

  test("an admin's purge stays in this tenant: another tenant's marker keeps the bytes", async () => {
    const h = harness({ script: roles({ [PUBKEY2]: "admin" }) })
    await h.fetch(putAs(PNG, SK))
    await h.fetch(putAs(PNG, SK, OTHER_HOST))
    expect((await h.fetch(delReq(`/${PNG_SHA}`, delTok(PNG_SHA, { sk: SK2, extra: purge }).header))).status).toBe(204)
    expect(keysOf(h)).toEqual([`${PNG_SHA}.png`, markerOf(PNG_SHA, OTHER_HOST, PUBKEY)])
  })

  test("the owner's purge is global: every tenant's markers and the bytes go", async () => {
    const h = harness({ script: roles({ [PUBKEY2]: "owner" }) })
    await h.fetch(putAs(PNG, SK))
    await h.fetch(putAs(PNG, SK, OTHER_HOST))
    await h.fetch(putAs(JPEG, SK))
    expect((await h.fetch(delReq(`/${PNG_SHA}`, delTok(PNG_SHA, { sk: SK2, extra: purge }).header))).status).toBe(204)
    expect(keysOf(h)).toEqual([`${JPEG_SHA}.jpg`, markerOf(JPEG_SHA, HOST, PUBKEY)])
  })

  test("only the signed tag purges: [\"purge\", \"false\"] is a plain takedown", async () => {
    const h = harness({ script: roles({ [PUBKEY2]: "admin" }) })
    await h.fetch(putAs(PNG, SK))
    expect((await h.fetch(delReq(`/${PNG_SHA}`, delTok(PNG_SHA, { sk: SK2, extra: [["purge", "false"]] }).header))).status).toBe(204)
    expect(keysOf(h)).toEqual([`_trash/${PNG_SHA}.png`])
  })
})

describe("delete: tokens and authorize", () => {
  test("local failures authorize gate-only, never consume the token, and answer 401/403/404", async () => {
    const h = harness()
    await h.fetch(putAs(PNG, SK))
    const before = h.mem.snapshot()
    const cases: Array<[Request, number]> = [
      [delReq(`/${PNG_SHA}`), 401],
      [delReq(`/${PNG_SHA}`, upTok(PNG_SHA)), 401],
      [delReq(`/${PNG_SHA}`, signed(SK, [["t", "delete"], ["x", PNG_SHA]]).header), 401],
      [delReq(`/${PNG_SHA}`, signed(SK, [["t", "delete"], ["x", PNG_SHA], exp], NOW - 4000).header), 401],
      [delReq(`/${PNG_SHA}`, delTok(OTHER).header), 403],
      [delReq(`/${PNG_SHA}`, signed(SK, [["t", "delete"], exp]).header), 403],
      [delReq(`/media/${PNG_SHA}.thumb.jpg`, delTok(PNG_SHA).header), 404],
    ]
    for (const [request, status] of cases) {
      h.log.length = 0
      const res = await h.fetch(request)
      expect(res.status, `${request.url} ${status}`).toBe(status)
      expect(h.authorizeCalls()).toEqual([{ tenant: HOST, verb: "delete" }])
    }
    expect(h.mem.snapshot()).toEqual(before)
  })

  test("several x tags delete only the URL's blob", async () => {
    const h = harness()
    await h.fetch(putAs(PNG, SK))
    await h.fetch(putAs(JPEG, SK))
    const tok = signed(SK, [["t", "delete"], ["x", JPEG_SHA], ["x", PNG_SHA], exp])
    expect((await h.fetch(delReq(`/${PNG_SHA}`, tok.header))).status).toBe(204)
    expect(keysOf(h)).toEqual([`${JPEG_SHA}.jpg`, `_trash/${PNG_SHA}.png`, markerOf(JPEG_SHA, HOST, PUBKEY)])
  })

  test("the host's refusals map as for other verbs: a reused token (Denied 401) and a ban (Denied 403)", async () => {
    for (const [status, message] of [[401, "delete token already used"], [403, "relay membership required"]] as const) {
      const h = harness({ script: (input) => (input.pubkey === undefined ? allow(input) : Effect.fail(new Denied({ status, message }))) })
      await h.fetch(putAs(PNG, SK))
      const before = h.mem.snapshot()
      const res = await h.fetch(delReq(`/${PNG_SHA}`, delTok(PNG_SHA).header))
      expect(res.status).toBe(status)
      expect(await body(res)).toEqual({ error: message })
      expect(h.mem.snapshot()).toEqual(before)
    }
  })

  test("the gate's refusal is answered verbatim", async () => {
    const h = harness({ script: () => Effect.fail(new GateResponse({ response: new Response("importing", { status: 503 }) })) })
    const res = await h.fetch(delReq(`/${PNG_SHA}`, delTok(PNG_SHA).header))
    expect(res.status).toBe(503)
    expect(await res.text()).toBe("importing")
  })

  test("unconfigured storage answers 501 after a gate-only authorize", async () => {
    const h = harness({ unconfigured: true })
    const res = await h.fetch(delReq(`/${PNG_SHA}`, delTok(PNG_SHA).header))
    expect(res.status).toBe(501)
    expect(h.authorizeCalls()).toEqual([{ tenant: HOST, verb: "delete" }])
  })
})

describe("delete: races and budget (no lock)", () => {
  test("an upload whose marker lands while the bytes move to _trash/ wins: the bytes are restored", async () => {
    let racing = false
    const mem = { current: undefined as MemoryStore | undefined }
    const h = harness({
      storeOverride: {
        delete: (key) =>
          Effect.sync(() => {
            const store = mem.current!
            store.entries.delete(key)
            // The racing upload writes its marker just after the original is removed.
            if (racing && key === `${PNG_SHA}.png`) store.seed(markerOf(PNG_SHA, HOST, PUBKEY2), new Uint8Array(0), {})
          }),
      },
    })
    mem.current = h.mem
    await h.fetch(putAs(PNG, SK))
    racing = true
    expect((await h.fetch(delReq(`/${PNG_SHA}`, delTok(PNG_SHA).header))).status).toBe(204)
    racing = false
    expect(keysOf(h)).toEqual([`${PNG_SHA}.png`, markerOf(PNG_SHA, HOST, PUBKEY2)])
    expect(h.mem.entries.get(`${PNG_SHA}.png`)?.bytes).toEqual(PNG)
    expect((await h.fetch(authedGet(PNG_SHA))).status).toBe(200)
  })

  test("an upload whose bytes vanish right after its put puts them again", async () => {
    let vanish = true
    const mem = { current: undefined as MemoryStore | undefined }
    const h = harness({
      storeOverride: {
        put: (key, bytes, meta) =>
          Effect.sync(() => {
            mem.current!.seed(key, bytes, meta)
            // A racing delete's move removes the blob right after the first put.
            if (vanish && key === `${PNG_SHA}.png`) {
              vanish = false
              mem.current!.entries.delete(key)
            }
          }),
      },
    })
    mem.current = h.mem
    expect((await h.fetch(putAs(PNG, SK))).status).toBe(200)
    expect(keysOf(h)).toEqual([`${PNG_SHA}.png`, markerOf(PNG_SHA, HOST, PUBKEY)])
  })

  test("a re-upload after a delete stores the bytes again", async () => {
    const h = harness()
    await h.fetch(putAs(PNG, SK))
    await h.fetch(delReq(`/${PNG_SHA}`, delTok(PNG_SHA).header))
    expect((await h.fetch(putAs(PNG, SK))).status).toBe(200)
    expect((await h.fetch(authedGet(PNG_SHA))).status).toBe(200)
  })

  test("a soft delete needs the blob's size of the budget; a 429 changes nothing", async () => {
    const budget = new UploadBudget(2 * MAX_BYTES)
    const h = harness({ budget })
    expect((await h.fetch(putAs(PNG, SK))).status).toBe(200)
    const release = budget.tryTake(2 * MAX_BYTES - PNG.length + 1)!
    const before = h.mem.snapshot()
    const refused = await h.fetch(delReq(`/${PNG_SHA}`, delTok(PNG_SHA).header))
    expect(refused.status).toBe(429)
    expect(refused.headers.get("retry-after")).toBe("2")
    expect(h.mem.snapshot()).toEqual(before)
    release()
    expect((await h.fetch(delReq(`/${PNG_SHA}`, delTok(PNG_SHA).header))).status).toBe(204)
    expect(budget.inFlight).toBe(0)
  })
})

// =============================================================================
// Metadata modes (stage 4)
// =============================================================================

describe("metadata: the token asks, the tenant caps", () => {
  const putMeta = (bytes: Uint8Array, extra: string[][]): Request => {
    const sha = shaOf(bytes)
    return new Request(`${BASE}/upload`, {
      method: "PUT",
      headers: { authorization: token([["t", "upload"], ["x", sha], exp, ...extra]), "x-sha-256": sha },
      body: bytes,
    })
  }
  const CAMERA = cameraJpeg()
  const CAMERA_GPS = cameraJpeg({ gps: true })

  test("unset: strip everywhere, a keep tag changes nothing (Buzz's 422)", async () => {
    const h = harness()
    for (const extra of [[], [["metadata", "keep"]], [["metadata", "keep-gps"]]]) {
      const res = await h.fetch(putMeta(CAMERA, extra))
      expect(res.status).toBe(422)
      expect(await body(res)).toEqual({ error: "metadata forbidden" })
    }
  })

  test("tenant allows keep: a keep upload keeps camera metadata; GPS is refused; no tag is still strip", async () => {
    const h = harness({ metadataAllowed: () => "keep" })
    expect((await h.fetch(putMeta(CAMERA, [["metadata", "keep"]]))).status).toBe(200)
    expect(h.mem.entries.get(`${shaOf(CAMERA)}.jpg`)?.bytes).toEqual(CAMERA)
    const gps = await h.fetch(putMeta(CAMERA_GPS, [["metadata", "keep"]]))
    expect(gps.status).toBe(422)
    expect(await body(gps)).toEqual({ error: "location metadata forbidden" })
    // asking for more than the tenant allows is strip, so 422 as today
    expect((await h.fetch(putMeta(CAMERA_GPS, [["metadata", "keep-gps"]]))).status).toBe(422)
    expect((await h.fetch(putMeta(cameraJpeg({ orientation: 1, le: true }), []))).status).toBe(422)
  })

  test("tenant allows keep-gps: a keep-gps upload keeps location", async () => {
    const h = harness({ metadataAllowed: () => "keep-gps" })
    expect((await h.fetch(putMeta(CAMERA_GPS, [["metadata", "keep-gps"]]))).status).toBe(200)
  })

  test("the sanitizer's keep output is accepted under keep", async () => {
    const h = harness({ metadataAllowed: () => "keep" })
    const out = await Effect.runPromise(sanitize(CAMERA_GPS, { mode: "keep" }))
    expect(out.kind).toBe("clean")
    if (out.kind !== "clean") return
    expect(out.originalSha256).toBe(shaOf(CAMERA_GPS))
    expect((await h.fetch(putMeta(out.bytes, [["metadata", "keep"]]))).status).toBe(200)
  })

  test("a repeated or unknown metadata tag is 400 before the body is read; storage untouched", async () => {
    const h = harness({ metadataAllowed: () => "keep-gps" })
    for (const extra of [[["metadata", "keep"], ["metadata", "keep"]], [["metadata", "everything"]], [["metadata"]], [["metadata", "keep", "2"]]]) {
      const res = await h.fetch(putMeta(CAMERA, extra))
      expect(res.status, JSON.stringify(extra)).toBe(400)
      expect(await body(res)).toEqual({ error: "invalid metadata tag" })
    }
    expect(h.mem.snapshot()).toEqual([])
  })

  test("the tenant is passed to the policy", async () => {
    const seen: string[] = []
    const h = harness({ metadataAllowed: (tenant) => (seen.push(tenant), "strip") })
    await h.fetch(putMeta(CAMERA, [["metadata", "keep"]]))
    expect(seen).toEqual([HOST])
  })
})
