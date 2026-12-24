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
 *
 * Stage 3 adds BUD-12 delete (./delete.ts): every accepted upload writes an
 * uploader marker before the bytes, and `DELETE /<sha256>[.ext]` or
 * `/media/<sha256>[.ext]` removes markers and, when none remain, moves the
 * bytes to `_trash/` (or purges them). Its authorize call also consumes the
 * one-time token.
 */
import { Effect, Layer } from "effect"
import { extractBlossomAuth, verifyBlossomAuthEvent, verifyGetScope, type BlossomAuthEvent } from "../auth/token.js"
import { readBounded, sha256Hex } from "../body.js"
import { blobHeaders, descriptorFrom, type BlobDescriptor } from "../descriptor.js"
import { invalidMetadataTag, MediaError, RateLimitedError, tooLarge, unauthorized } from "../errors.js"
import { effectiveMode, requestedMode, type MetadataMode } from "../metadata.js"
import { hasHex64, isDeleteRoute, isMediaRoute, parseDeletePath, parseMediaPath } from "../paths.js"
import { MAX_RANGE_CHUNK, parseByteRange } from "../range.js"
import { BlobIndex } from "../store/BlobIndex.js"
import { BlobStore, StoreError } from "../store/BlobStore.js"
import { classify } from "../validate/index.js"
import { budgetRefusal, uploadCost, type UploadBudget } from "./budget.js"
import { deleteBlob, storeWithMarker } from "./delete.js"
import { GateResponse, Hooks, type AuthorizeError, type Authorized, type Verb } from "./Hooks.js"

export { isDeleteRoute, isMediaRoute } from "../paths.js"

/** Whether the handler serves this request: the media routes or a BUD-12 delete. */
export const isBlossomRoute = (method: string, pathname: string): boolean =>
  isMediaRoute(method, pathname) || isDeleteRoute(method, pathname)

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
  /**
   * The most metadata a tenant's uploads may keep (../metadata.ts). Omitted
   * means `strip` everywhere: Buzz's rule, every image or video with metadata
   * is 422.
   */
  readonly metadataAllowed?: (tenant: string) => MetadataMode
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
): Effect.Effect<Authorized, MediaError | GateResponse> =>
  hooks
    .authorize({
      tenant,
      verb,
      pubkey: auth.pubkey,
      attestation: { tag: request.headers.get("x-auth-tag"), createdAt: auth.created_at },
      ...(verb === "delete" ? { tokenId: auth.id } : {}),
    })
    .pipe(Effect.mapError(refusal))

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
  tenant: string,
  nowSec: number
): Effect.Effect<BlobDescriptor, MediaError | StoreError, BlobStore> =>
  Effect.gen(function* () {
    // BUD-11: X-SHA-256 is mandatory and must be named by the signed `x` tag.
    const claimed = request.headers.get("x-sha-256") ?? undefined
    if (!hasHex64(claimed)) return yield* Effect.fail(unauthorized())
    if (!auth.tags.some((t) => t[0] === "x" && t[1] === claimed)) return yield* Effect.fail(unauthorized())
    // Stage 4: the token may ask to keep metadata; the tenant caps it. A bad
    // tag is refused before the body is read.
    const requested = requestedMode(auth.tags)
    if (requested === undefined) return yield* Effect.fail(invalidMetadataTag())
    const mode = effectiveMode(requested, opts.metadataAllowed?.(tenant) ?? "strip")

    // Refuse early on a declared oversize body, then enforce the cap while reading.
    const declared = Number(request.headers.get("content-length") ?? "")
    if (Number.isFinite(declared) && declared > opts.maxBytes) return yield* Effect.fail(tooLarge())
    const bytes = yield* attemptPromise(() => readBounded(request.body, opts.maxBytes))

    // The body must hash to what the signed proof committed to.
    const actual = yield* attemptPromise(() => sha256Hex(bytes))
    if (actual !== claimed) return yield* Effect.fail(unauthorized())

    const { sniffed, extra } = yield* attempt(() => classify(bytes, url.pathname === "/media/upload", opts.maxBytes, mode))
    const key = `${actual}.${sniffed.ext}`
    const meta: Record<string, string> = {
      mime: sniffed.mime,
      ext: sniffed.ext,
      size: String(bytes.byteLength),
      uploaded: String(nowSec),
      ...extra,
    }
    // Stage 3: the uploader marker goes first (see ./delete.ts), then the
    // bytes if absent. An existing blob answers its stored descriptor.
    const { existing } = yield* storeWithMarker({ sha256: actual, tenant, pubkey: auth.pubkey, nowSec }, key, bytes, meta)
    return descriptorFrom(url, actual, sniffed.ext, existing ?? meta)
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
    const descriptor = yield* withBudget(opts.budget, cost, storeUpload(request, url, opts, auth, tenant, nowSec))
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
// Delete (BUD-12, stage 3)
// =============================================================================

const handleDelete = (request: Request, url: URL, opts: HandlerOptions, hooks: Hooks, tenant: string, nowSec: number) =>
  Effect.gen(function* () {
    // Every local check comes before the one authorize call, so a token that
    // fails them is not consumed.
    const checked = local(() => {
      const path = parseDeletePath(url.pathname)
      const auth = extractBlossomAuth(request.headers.get("authorization"))
      verifyBlossomAuthEvent(auth, "delete", url.host, nowSec)
      // BUD-12: an `x` tag must name this blob. Several `x` tags never delete several blobs.
      if (!auth.tags.some((t) => t[0] === "x" && t[1] === path.sha256)) throw new MediaError(403, "insufficient scope")
      return { path, auth }
    })
    if (checked instanceof MediaError) {
      yield* gateOnly(hooks, tenant, "delete")
      return yield* Effect.fail(checked)
    }
    const { path, auth } = checked
    const { role } = yield* admit(hooks, tenant, "delete", request, auth)
    yield* deleteBlob({
      sha256: path.sha256,
      ...(path.ext === undefined ? {} : { ext: path.ext }),
      tenant,
      pubkey: auth.pubkey,
      role,
      purge: auth.tags.some((t) => t[0] === "purge" && t[1] === "true"),
      nowSec,
      ...(opts.budget === undefined ? {} : { budget: opts.budget }),
    })
    return new Response(null, { status: 204, headers: opts.extraHeaders })
  })

// =============================================================================
// Entry point
// =============================================================================

/**
 * Build the media handler. Routes: PUT /upload, /media/upload;
 * GET|HEAD /media/<sha256>[.ext|.thumb.jpg]; DELETE /<sha256>[.ext],
 * /media/<sha256>[.ext].
 */
export const makeHandler =
  (opts: HandlerOptions) =>
  (request: Request): Effect.Effect<Response, never, BlobStore | BlobIndex | Hooks> => {
    const isHead = request.method === "HEAD"
    const verb: Verb = request.method === "PUT" ? "upload" : request.method === "DELETE" ? "delete" : "get"
    const program: Effect.Effect<Response, Failure, BlobStore | BlobIndex | Hooks> = Effect.gen(function* () {
      const url = new URL(request.url)
      const hooks = yield* Hooks
      const tenant = opts.tenant(url)
      if (opts.unconfigured === true) {
        yield* gateOnly(hooks, tenant, verb)
        return json({ error: "media storage is not configured" }, 501, opts.extraHeaders)
      }
      const nowSec = yield* hooks.now
      if (verb === "upload") return yield* handleUpload(request, url, opts, hooks, tenant, nowSec)
      if (verb === "delete") return yield* handleDelete(request, url, opts, hooks, tenant, nowSec)
      return yield* handleRead(request, url, opts, hooks, tenant, nowSec)
    })
    return program.pipe(
      Effect.catch((error) => Effect.succeed(answer(error, isHead, opts.extraHeaders))),
      Effect.catchCause(() => Effect.succeed(json({ error: "internal error" }, 500, opts.extraHeaders)))
    )
  }

const unbound = (): Effect.Effect<never> => Effect.die(new Error("media storage is not configured"))

/** BlobStore and BlobIndex for an `unconfigured` handler, which never calls them. */
export const UnconfiguredStorage: Layer.Layer<BlobStore | BlobIndex> = Layer.mergeAll(
  Layer.succeed(BlobStore, { head: unbound, get: unbound, put: unbound, delete: unbound, list: unbound }),
  Layer.succeed(BlobIndex, { lookup: unbound })
)
