/**
 * The host-agnostic Blossom media handler (stage 2): stage 1's
 * `handleMediaRequest` from src/relay/backends/cloudflare/DoMedia.ts, on
 * Effect services. Same answers byte for byte: statuses, JSON bodies, header
 * sets, HEAD without a body, 206/416 shapes, and the same storage calls in the
 * same order.
 *
 * What the relay object decided inline (its gate, membership, the per-key
 * upload rate) is now ONE `Hooks.authorize` call per request, always before
 * storage (see ./Hooks.ts):
 *
 * - storage unconfigured: gate-only authorize, then 501;
 * - a local check fails (path, token): gate-only authorize; the gate's own
 *   refusal wins, else the local error is answered;
 * - otherwise authorize with the signer's pubkey and attestation.
 *
 * The per-key "2 uploads in flight" cap is gone; an optional per-isolate
 * `UploadBudget` of in-flight bytes replaces it.
 */
import { Effect, Layer } from "effect"
import { extractBlossomAuth, verifyBlossomAuthEvent, verifyGetScope, type BlossomAuthEvent } from "../auth/token.js"
import { readBounded, sha256Hex } from "../body.js"
import { blobHeaders, descriptorFrom, type BlobDescriptor } from "../descriptor.js"
import { MediaError, RateLimitedError, tooLarge, unauthorized } from "../errors.js"
import { hasHex64, parseMediaPath } from "../paths.js"
import { MAX_RANGE_CHUNK, parseByteRange } from "../range.js"
import { BlobIndex } from "../store/BlobIndex.js"
import { BlobStore, StoreError } from "../store/BlobStore.js"
import { classify } from "../validate/index.js"
import { budgetRefusal, uploadCost, type UploadBudget } from "./budget.js"
import { GateResponse, Hooks, type AuthorizeError, type Verb } from "./Hooks.js"

export { isMediaRoute } from "../paths.js"

export interface HandlerOptions {
  /** Largest upload body buffered, in bytes. */
  readonly maxBytes: number
  /** Headers added to every answer (CORS), exactly as stage 1 added them. */
  readonly extraHeaders: Record<string, string>
  /** Tenant key of a request, from its URL (host). */
  readonly tenant: (url: URL) => string
  /** Per-isolate in-flight upload bytes; omitted means no budget. */
  readonly budget?: UploadBudget
  /**
   * Storage is not bound: authorize gate-only, then answer 501. BlobStore and
   * BlobIndex are never touched, so `UnconfiguredStorage` may provide them.
   */
  readonly unconfigured?: boolean
}

type Failure = MediaError | StoreError | GateResponse

const json = (body: unknown, status: number, extra: Record<string, string>): Response =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...extra } })

const notFound = (): MediaError => new MediaError(404, "not found")

/** A thrown MediaError is a typed failure; anything else is a defect (500). */
const fromThrown = (error: unknown): Effect.Effect<never, MediaError> =>
  error instanceof MediaError ? Effect.fail(error) : Effect.die(error)

const attempt = <A>(f: () => A): Effect.Effect<A, MediaError> =>
  Effect.suspend(() => {
    try {
      return Effect.succeed(f())
    } catch (error) {
      return fromThrown(error)
    }
  })

const attemptPromise = <A>(f: () => Promise<A>): Effect.Effect<A, MediaError> =>
  Effect.flatMap(
    Effect.promise(() =>
      f().then(
        (value) => ({ ok: true as const, value }),
        (error: unknown) => ({ ok: false as const, error })
      )
    ),
    (r) => (r.ok ? Effect.succeed(r.value) : fromThrown(r.error))
  )

/** Run a local check; a MediaError is returned, anything else rethrown (a defect). */
const local = <A>(f: () => A): A | MediaError => {
  try {
    return f()
  } catch (error) {
    if (error instanceof MediaError) return error
    throw error
  }
}

/** The answer to an admission refusal. */
const refusal = (error: AuthorizeError): MediaError | GateResponse => {
  switch (error._tag) {
    case "GateResponse":
      return error
    case "Denied":
      return new MediaError(error.status, error.message)
    case "RateLimited":
      return new RateLimitedError(error.message, error.retryAfterSecs)
    case "HostUnavailable":
      return new MediaError(503, "media authorization unavailable")
  }
}

/** Gate-only authorize: only the host's own gate refusal fails it. */
const gateOnly = (hooks: Hooks, tenant: string, verb: Verb): Effect.Effect<void, GateResponse> =>
  hooks.authorize({ tenant, verb }).pipe(
    Effect.asVoid,
    Effect.catch((error) => (error._tag === "GateResponse" ? Effect.fail(error) : Effect.void))
  )

/** Full authorize for a signer whose token verified. */
const admit = (
  hooks: Hooks,
  tenant: string,
  verb: Verb,
  request: Request,
  auth: BlossomAuthEvent
): Effect.Effect<void, MediaError | GateResponse> =>
  hooks
    .authorize({
      tenant,
      verb,
      pubkey: auth.pubkey,
      attestation: { tag: request.headers.get("x-auth-tag"), createdAt: auth.created_at },
    })
    .pipe(Effect.asVoid, Effect.mapError(refusal))

const answer = (error: Failure, isHead: boolean, extra: Record<string, string>): Response => {
  if (error instanceof GateResponse) return error.response
  if (error instanceof StoreError) return json({ error: "internal error" }, 500, extra)
  if (error instanceof RateLimitedError) {
    const headers = { ...extra, "Retry-After": String(error.retryAfterSecs) }
    return json({ error: error.message, retry_after_secs: error.retryAfterSecs }, 429, headers)
  }
  // HEAD must not carry a body.
  return isHead ? new Response(null, { status: error.status, headers: extra }) : json({ error: error.message }, error.status, extra)
}

// =============================================================================
// Upload
// =============================================================================

const storeUpload = (
  request: Request,
  url: URL,
  opts: HandlerOptions,
  auth: BlossomAuthEvent,
  nowSec: number
): Effect.Effect<BlobDescriptor, MediaError | StoreError, BlobStore> =>
  Effect.gen(function* () {
    const store = yield* BlobStore
    // BUD-11: X-SHA-256 is mandatory and must be named by the signed `x` tag.
    const claimed = request.headers.get("x-sha-256") ?? undefined
    if (!hasHex64(claimed)) return yield* Effect.fail(unauthorized())
    if (!auth.tags.some((t) => t[0] === "x" && t[1] === claimed)) return yield* Effect.fail(unauthorized())

    // Refuse early on a declared oversize body, then enforce the cap while reading.
    const declared = Number(request.headers.get("content-length") ?? "")
    if (Number.isFinite(declared) && declared > opts.maxBytes) return yield* Effect.fail(tooLarge())
    const bytes = yield* attemptPromise(() => readBounded(request.body, opts.maxBytes))

    // The body must hash to what the signed proof committed to.
    const actual = yield* attemptPromise(() => sha256Hex(bytes))
    if (actual !== claimed) return yield* Effect.fail(unauthorized())

    const { sniffed, extra } = yield* attempt(() => classify(bytes, url.pathname === "/media/upload", opts.maxBytes))
    const key = `${actual}.${sniffed.ext}`
    const existing = yield* store.head(key)
    if (existing?.meta?.mime !== undefined) {
      return descriptorFrom(url, actual, sniffed.ext, { ...existing.meta, size: String(existing.size) })
    }
    const meta: Record<string, string> = {
      mime: sniffed.mime,
      ext: sniffed.ext,
      size: String(bytes.byteLength),
      uploaded: String(nowSec),
      ...extra,
    }
    yield* store.put(key, bytes, meta)
    return descriptorFrom(url, actual, sniffed.ext, meta)
  })

/** Hold `budget` bytes for the upload while `effect` runs; released on every exit. */
const withBudget = <A, E, R>(
  budget: UploadBudget | undefined,
  cost: number,
  effect: Effect.Effect<A, E, R>
): Effect.Effect<A, E | MediaError, R> =>
  budget === undefined
    ? effect
    : Effect.acquireUseRelease(
        Effect.suspend(() => {
          const release = budget.tryTake(cost)
          return release === undefined ? Effect.fail(budgetRefusal()) : Effect.succeed(release)
        }),
        () => effect,
        (release) => Effect.sync(release)
      )

const handleUpload = (request: Request, url: URL, opts: HandlerOptions, hooks: Hooks, tenant: string, nowSec: number) =>
  Effect.gen(function* () {
    const auth = local(() => {
      const event = extractBlossomAuth(request.headers.get("authorization"))
      verifyBlossomAuthEvent(event, "upload", url.host, nowSec)
      return event
    })
    if (auth instanceof MediaError) {
      yield* gateOnly(hooks, tenant, "upload")
      return yield* Effect.fail(auth)
    }
    yield* admit(hooks, tenant, "upload", request, auth)
    const cost = uploadCost(request.headers.get("content-length"), opts.maxBytes)
    const descriptor = yield* withBudget(opts.budget, cost, storeUpload(request, url, opts, auth, nowSec))
    return json(descriptor, 200, opts.extraHeaders)
  })

// =============================================================================
// Serving
// =============================================================================

const handleRead = (request: Request, url: URL, opts: HandlerOptions, hooks: Hooks, tenant: string, nowSec: number) =>
  Effect.gen(function* () {
    const checked = local(() => {
      const path = parseMediaPath(url.pathname.slice("/media/".length))
      const auth = extractBlossomAuth(request.headers.get("authorization"))
      verifyBlossomAuthEvent(auth, "get", url.host, nowSec)
      return { path, auth }
    })
    if (checked instanceof MediaError) {
      yield* gateOnly(hooks, tenant, "get")
      return yield* Effect.fail(checked)
    }
    const { path, auth } = checked
    yield* admit(hooks, tenant, "get", request, auth)
    yield* attempt(() => verifyGetScope(auth, path.sha256, url.host))

    // Resolve the stored object: an explicit ext must equal the stored one.
    const index = yield* BlobIndex
    const store = yield* BlobStore
    const blob = yield* index.lookup(path.sha256)
    if (blob === undefined) return yield* Effect.fail(notFound())
    const { key, meta } = blob
    if (path.ext !== undefined && path.ext !== meta.ext) return yield* Effect.fail(notFound())
    // Thumbnails are not generated; an image's thumb serves the stored original.
    if (path.thumb && !meta.mime.startsWith("image/")) return yield* Effect.fail(notFound())

    const total = blob.size
    const headers = blobHeaders(meta.mime, opts.extraHeaders)
    if (request.method === "HEAD") {
      return new Response(null, { status: 200, headers: { ...headers, "Content-Length": String(total) } })
    }

    const rangeHeader = request.headers.get("range")
    if (rangeHeader !== null && !rangeHeader.includes(",")) {
      const parsed = parseByteRange(rangeHeader, total)
      if (parsed === undefined || parsed[0] >= total) {
        return new Response(null, { status: 416, headers: { ...opts.extraHeaders, "Content-Range": `bytes */${total}` } })
      }
      const start = parsed[0]
      const end = Math.min(parsed[1], total - 1, start + MAX_RANGE_CHUNK - 1)
      const part = yield* store.get(key, { offset: start, length: end - start + 1 })
      if (part === undefined) return yield* Effect.fail(notFound())
      return new Response(part.body, {
        status: 206,
        headers: { ...headers, "Content-Range": `bytes ${start}-${end}/${total}`, "Content-Length": String(end - start + 1) },
      })
    }

    const object = yield* store.get(key)
    if (object === undefined) return yield* Effect.fail(notFound())
    return new Response(object.body, { status: 200, headers: { ...headers, "Content-Length": String(total) } })
  })

// =============================================================================
// Entry point
// =============================================================================

/** Build the media handler. Routes: PUT /upload, /media/upload; GET|HEAD /media/<sha256>[.ext|.thumb.jpg]. */
export const makeHandler =
  (opts: HandlerOptions) =>
  (request: Request): Effect.Effect<Response, never, BlobStore | BlobIndex | Hooks> => {
    const isHead = request.method === "HEAD"
    const verb: Verb = request.method === "PUT" ? "upload" : "get"
    const program: Effect.Effect<Response, Failure, BlobStore | BlobIndex | Hooks> = Effect.gen(function* () {
      const url = new URL(request.url)
      const hooks = yield* Hooks
      const tenant = opts.tenant(url)
      if (opts.unconfigured === true) {
        yield* gateOnly(hooks, tenant, verb)
        return json({ error: "media storage is not configured" }, 501, opts.extraHeaders)
      }
      const nowSec = yield* hooks.now
      return verb === "upload"
        ? yield* handleUpload(request, url, opts, hooks, tenant, nowSec)
        : yield* handleRead(request, url, opts, hooks, tenant, nowSec)
    })
    return program.pipe(
      Effect.catch((error) => Effect.succeed(answer(error, isHead, opts.extraHeaders))),
      Effect.catchCause(() => Effect.succeed(json({ error: "internal error" }, 500, opts.extraHeaders)))
    )
  }

const unbound = (): Effect.Effect<never> => Effect.die(new Error("media storage is not configured"))

/** BlobStore and BlobIndex for an `unconfigured` handler, which never calls them. */
export const UnconfiguredStorage: Layer.Layer<BlobStore | BlobIndex> = Layer.mergeAll(
  Layer.succeed(BlobStore, { head: unbound, get: unbound, put: unbound, list: unbound }),
  Layer.succeed(BlobIndex, { lookup: unbound })
)
