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
import { UnconfiguredStorage, makeHandler, type HandlerOptions } from "../src/server/handler.js"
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
import { jpeg, PDF, png } from "./fixtures/media.js"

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
  opts: { script?: Script; budget?: UploadBudget; unconfigured?: boolean; storeOverride?: Partial<BlobStore> } = {}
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
      return { head: wrap("head", s.head), get: wrap("get", s.get), put: wrap("put", s.put), list: wrap("list", s.list) }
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
    expect(h.log.filter((e) => typeof e === "string")).toEqual([`head ${PNG_SHA}.png`, `put ${PNG_SHA}.png`])
    expect(h.mem.snapshot()).toEqual([
      { key: `${PNG_SHA}.png`, bytes: PNG, meta: { mime: "image/png", ext: "png", size: String(PNG.length), uploaded: String(NOW), dim: "3x2" } },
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

    // Dedup: a later upload of the same bytes answers the stored descriptor and writes nothing.
    h.now = NOW + 100
    h.log.length = 0
    const again = await h.fetch(putReq(PNG))
    expect(((await body(again)) as { uploaded: number }).uploaded).toBe(NOW)
    expect(h.log.filter((e) => typeof e === "string")).toEqual([`head ${PNG_SHA}.png`])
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
