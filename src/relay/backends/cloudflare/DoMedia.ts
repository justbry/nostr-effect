/**
 * Buzz-compatible Blossom media for the Durable Object relay, stored in R2.
 *
 * Routes (contract: `buzz-relay/src/api/media.rs`, `buzz-media`):
 *   PUT  /upload, /media/upload   kind:24242 `t=upload` auth, JSON BlobDescriptor
 *   GET|HEAD /media/<sha256>[.ext|.thumb.jpg]   kind:24242 `t=get` auth, Range support
 *
 * One R2 object per blob, keyed `<sha256>.<ext>`; the sidecar Buzz keeps as a
 * second object lives in the object's `customMetadata`, so blob and metadata
 * are written atomically. Uploads are buffered (bounded by `maxBytes`) because
 * the body must be hashed and sniffed before anything is stored.
 *
 * Verification follows Buzz's Permissive (pre-NIP-FI) rules: 3600 s proof
 * window, optional `server` tag that must match when present.
 */
import { Effect } from "effect"
import { Accept, Reject, type Policy } from "../../core/policy/Policy.js"
import { createModule, type NipModule } from "../../core/nip/NipModule.js"
import { extractBlossomAuth, verifyBlossomAuthEvent, verifyGetScope, type BlossomAuthEvent } from "blossom-effect/auth"
import { readBounded, sha256Hex } from "blossom-effect/body"
import { blobHeaders, descriptorFrom, type BlobDescriptor } from "blossom-effect/descriptor"
import { MediaError, RateLimitedError, unauthorized } from "blossom-effect/errors"
import { validateImetaTags, verifyImetaBlobs } from "blossom-effect/imeta"
import { hasHex64, parseMediaPath } from "blossom-effect/paths"
import { MAX_RANGE_CHUNK, parseByteRange } from "blossom-effect/range"
import { DEFAULT_MAX_UPLOAD_BYTES, classify } from "blossom-effect/validate"

export { DEFAULT_MAX_UPLOAD_BYTES, MediaError, RateLimitedError, type BlobDescriptor }
export { isMediaRoute, mediaBasesFromRelayUrls } from "blossom-effect/paths"

// =============================================================================
// Types
// =============================================================================

/** The slice of an R2 bucket the media routes use. */
export interface MediaBucket {
  head(key: string): Promise<MediaObjectHead | null>
  get(key: string, options?: { range?: { offset: number; length: number } }): Promise<MediaObjectBody | null>
  put(
    key: string,
    value: ArrayBuffer | ArrayBufferView,
    options?: { customMetadata?: Record<string, string> }
  ): Promise<unknown>
  delete(key: string): Promise<void>
  list(options?: { prefix?: string; limit?: number }): Promise<{ objects: ReadonlyArray<{ key: string }> }>
}

export interface MediaObjectHead {
  readonly key: string
  readonly size: number
  readonly customMetadata?: Record<string, string> | undefined
}

export interface MediaObjectBody extends MediaObjectHead {
  readonly body: ReadableStream
}

/** Buzz upload limits: 30 uploads per key per minute, 2 in flight per key. */
export const UPLOAD_RATE_LIMIT = 30
export const UPLOAD_RATE_WINDOW_SECS = 60
export const UPLOAD_MAX_IN_FLIGHT = 2
const LIMITER_PRUNE_AT = 1_000

/**
 * Sliding-window upload limiter. The relay Durable Object is a single
 * instance, so counting in its memory is exact; a hibernation wake only
 * forgets the last minute.
 */
export class UploadLimiter {
  private readonly recent = new Map<string, number[]>()
  private readonly inFlight = new Map<string, number>()

  /** Take a slot for `pubkey`; returns the release function, or throws 429. */
  acquire(pubkey: string, nowSec: number): () => void {
    const times = this.window(pubkey, nowSec)
    const active = this.inFlight.get(pubkey) ?? 0
    if (active >= UPLOAD_MAX_IN_FLIGHT) {
      throw new RateLimitedError(
        `Too many uploads in progress: at most ${UPLOAD_MAX_IN_FLIGHT} at a time per key. Wait for one to finish, then try again.`,
        2
      )
    }
    times.push(nowSec)
    this.recent.set(pubkey, times)
    this.inFlight.set(pubkey, active + 1)
    return () => {
      const left = (this.inFlight.get(pubkey) ?? 1) - 1
      if (left <= 0) this.inFlight.delete(pubkey)
      else this.inFlight.set(pubkey, left)
    }
  }

  /**
   * Take one slot of the per-minute window only, or throw the same 429 as
   * {@link acquire}. For the Worker's media path (one authorize call per
   * upload): the upload runs outside this object, so there is no in-flight
   * count to keep.
   */
  take(pubkey: string, nowSec: number): void {
    const times = this.window(pubkey, nowSec)
    times.push(nowSec)
    this.recent.set(pubkey, times)
  }

  /** `pubkey`'s upload times inside the window; throws 429 when it is full. */
  private window(pubkey: string, nowSec: number): number[] {
    if (this.recent.size > LIMITER_PRUNE_AT) this.prune(nowSec)
    const windowStart = nowSec - UPLOAD_RATE_WINDOW_SECS
    const times = (this.recent.get(pubkey) ?? []).filter((t) => t > windowStart)
    if (times.length >= UPLOAD_RATE_LIMIT) {
      this.recent.set(pubkey, times)
      const retryAfter = Math.max(1, (times[0] ?? nowSec) + UPLOAD_RATE_WINDOW_SECS - nowSec)
      throw new RateLimitedError(
        `Upload limit reached: at most ${UPLOAD_RATE_LIMIT} uploads per minute per key. Try again in ${retryAfter} second${retryAfter === 1 ? "" : "s"}.`,
        retryAfter
      )
    }
    return times
  }

  private prune(nowSec: number): void {
    const windowStart = nowSec - UPLOAD_RATE_WINDOW_SECS
    for (const [pubkey, times] of this.recent) {
      if (!times.some((t) => t > windowStart) && !this.inFlight.has(pubkey)) this.recent.delete(pubkey)
    }
  }
}

/** `MEDIA_MAX_BYTES` as the relay reads it: a positive integer, else {@link DEFAULT_MAX_UPLOAD_BYTES}. */
export const mediaMaxBytesOf = (value: string | undefined): number => {
  const maxBytes = Number.parseInt(value ?? "", 10)
  return maxBytes > 0 ? maxBytes : DEFAULT_MAX_UPLOAD_BYTES
}

export interface MediaContext {
  readonly bucket: MediaBucket
  /** Per-key upload limits; omitted means unlimited (tests). */
  readonly limiter?: UploadLimiter
  /** Largest upload body buffered, in bytes. */
  readonly maxBytes: number
  /** Headers added to every response (CORS). */
  readonly extraHeaders: Record<string, string>
  /** Current unix time in seconds; injectable for tests. */
  readonly nowSec?: number
  /**
   * Admission gate: relay membership and community ban. Omitted means no gate.
   * When it returns false for a signer whose token verified, the request is
   * refused with 403, the same refusal for a non-member and a banned key (Buzz
   * maps both to its relay-membership denial on media). `attestation` is the
   * request's NIP-OA tag (X-Auth-Tag header) and the proof event's `created_at`.
   */
  readonly isMember?: (
    pubkey: string,
    attestation?: { readonly tag: string | null; readonly createdAt: number }
  ) => boolean
}

const requireMember = (ctx: MediaContext, request: Request, auth: BlossomAuthEvent): void => {
  if (ctx.isMember === undefined) return
  const attestation = { tag: request.headers.get("x-auth-tag"), createdAt: auth.created_at }
  if (!ctx.isMember(auth.pubkey, attestation)) throw new MediaError(403, "relay membership required")
}

// =============================================================================
// Upload
// =============================================================================

/** Handle `PUT /upload` and `PUT /media/upload`. */
export const handleUpload = async (request: Request, url: URL, ctx: MediaContext): Promise<BlobDescriptor> => {
  const nowSec = ctx.nowSec ?? Math.floor(Date.now() / 1000)
  const auth = extractBlossomAuth(request.headers.get("authorization"))
  verifyBlossomAuthEvent(auth, "upload", url.host, nowSec)
  requireMember(ctx, request, auth)
  const release = ctx.limiter?.acquire(auth.pubkey, nowSec)
  try {
    return await storeUpload(request, url, ctx, auth, nowSec)
  } finally {
    release?.()
  }
}

const storeUpload = async (
  request: Request,
  url: URL,
  ctx: MediaContext,
  auth: BlossomAuthEvent,
  nowSec: number
): Promise<BlobDescriptor> => {
  // BUD-11: X-SHA-256 is mandatory and must be named by the signed `x` tag.
  const claimed = request.headers.get("x-sha-256") ?? undefined
  if (!hasHex64(claimed)) throw unauthorized()
  if (!auth.tags.some((t) => t[0] === "x" && t[1] === claimed)) throw unauthorized()

  // Refuse early on a declared oversize body, then enforce the cap while reading.
  const declared = Number(request.headers.get("content-length") ?? "")
  if (Number.isFinite(declared) && declared > ctx.maxBytes) throw new MediaError(413, "file too large")
  const bytes = await readBounded(request.body, ctx.maxBytes)

  // The body must hash to what the signed proof committed to.
  const actual = await sha256Hex(bytes)
  if (actual !== claimed) throw unauthorized()

  const { sniffed, extra } = classify(bytes, url.pathname === "/media/upload", ctx.maxBytes)
  const key = `${actual}.${sniffed.ext}`
  const existing = await ctx.bucket.head(key)
  if (existing?.customMetadata?.mime !== undefined) {
    return descriptorFrom(url, actual, sniffed.ext, { ...existing.customMetadata, size: String(existing.size) })
  }
  const meta: Record<string, string> = {
    mime: sniffed.mime,
    ext: sniffed.ext,
    size: String(bytes.byteLength),
    uploaded: String(nowSec),
    ...extra,
  }
  await ctx.bucket.put(key, bytes, { customMetadata: meta })
  return descriptorFrom(url, actual, sniffed.ext, meta)
}

// =============================================================================
// Serving
// =============================================================================

/** Handle `GET|HEAD /media/<sha256>[.ext|.thumb.jpg]`. */
export const handleRead = async (request: Request, url: URL, ctx: MediaContext): Promise<Response> => {
  const nowSec = ctx.nowSec ?? Math.floor(Date.now() / 1000)
  const path = parseMediaPath(url.pathname.slice("/media/".length))
  const auth = extractBlossomAuth(request.headers.get("authorization"))
  verifyBlossomAuthEvent(auth, "get", url.host, nowSec)
  requireMember(ctx, request, auth)
  verifyGetScope(auth, path.sha256, url.host)

  // Resolve the stored object: an explicit ext must equal the stored one.
  const listed = await ctx.bucket.list({ prefix: `${path.sha256}.`, limit: 1 })
  const key = listed.objects[0]?.key
  if (key === undefined) throw new MediaError(404, "not found")
  const head = await ctx.bucket.head(key)
  const meta = head?.customMetadata
  if (head === null || meta?.mime === undefined) throw new MediaError(404, "not found")
  if (path.ext !== undefined && path.ext !== meta.ext) throw new MediaError(404, "not found")
  // Thumbnails are not generated; an image's thumb serves the stored original.
  if (path.thumb && !meta.mime.startsWith("image/")) throw new MediaError(404, "not found")

  const total = head.size
  const headers = blobHeaders(meta.mime, ctx.extraHeaders)
  if (request.method === "HEAD") {
    return new Response(null, { status: 200, headers: { ...headers, "Content-Length": String(total) } })
  }

  const rangeHeader = request.headers.get("range")
  if (rangeHeader !== null && !rangeHeader.includes(",")) {
    const parsed = parseByteRange(rangeHeader, total)
    if (parsed === undefined || parsed[0] >= total) {
      return new Response(null, { status: 416, headers: { ...ctx.extraHeaders, "Content-Range": `bytes */${total}` } })
    }
    const start = parsed[0]
    const end = Math.min(parsed[1], total - 1, start + MAX_RANGE_CHUNK - 1)
    const part = await ctx.bucket.get(key, { range: { offset: start, length: end - start + 1 } })
    if (part === null) throw new MediaError(404, "not found")
    return new Response(part.body, {
      status: 206,
      headers: { ...headers, "Content-Range": `bytes ${start}-${end}/${total}`, "Content-Length": String(end - start + 1) },
    })
  }

  const object = await ctx.bucket.get(key)
  if (object === null) throw new MediaError(404, "not found")
  return new Response(object.body, { status: 200, headers: { ...headers, "Content-Length": String(total) } })
}

// =============================================================================
// Entry point
// =============================================================================

const json = (body: unknown, status: number, extra: Record<string, string>): Response =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...extra } })

/** Serve a media route. `bucket` undefined means R2 is not bound: answer 501. */
export const handleMediaRequest = async (
  request: Request,
  url: URL,
  bucket: MediaBucket | undefined,
  options: {
    maxBytes?: number
    extraHeaders: Record<string, string>
    nowSec?: number
    limiter?: UploadLimiter
    isMember?: MediaContext["isMember"]
  }
): Promise<Response> => {
  if (bucket === undefined) {
    return json({ error: "media storage is not configured" }, 501, options.extraHeaders)
  }
  const ctx: MediaContext = {
    bucket,
    maxBytes: options.maxBytes ?? DEFAULT_MAX_UPLOAD_BYTES,
    extraHeaders: options.extraHeaders,
    ...(options.limiter === undefined ? {} : { limiter: options.limiter }),
    ...(options.nowSec === undefined ? {} : { nowSec: options.nowSec }),
    ...(options.isMember === undefined ? {} : { isMember: options.isMember }),
  }
  try {
    if (request.method === "PUT") {
      return json(await handleUpload(request, url, ctx), 200, ctx.extraHeaders)
    }
    return await handleRead(request, url, ctx)
  } catch (error) {
    if (error instanceof RateLimitedError) {
      const headers = { ...ctx.extraHeaders, "Retry-After": String(error.retryAfterSecs) }
      return json({ error: error.message, retry_after_secs: error.retryAfterSecs }, 429, headers)
    }
    if (error instanceof MediaError) {
      // HEAD must not carry a body.
      return request.method === "HEAD"
        ? new Response(null, { status: error.status, headers: ctx.extraHeaders })
        : json({ error: error.message }, error.status, ctx.extraHeaders)
    }
    return json({ error: "internal error" }, 500, ctx.extraHeaders)
  }
}

// =============================================================================
// imeta (events that reference media)
// =============================================================================

/**
 * NipModule rejecting events whose `imeta` tags are malformed or name a blob
 * this relay does not hold. Rejections read `invalid: ...`, as Buzz's do.
 */
export const createMediaImetaModule = (bucket: MediaBucket, bases: readonly string[]): NipModule => {
  const policy: Policy<never> = (ctx) => {
    const imeta = ctx.event.tags.filter((t) => t[0] === "imeta")
    if (imeta.length === 0) return Effect.succeed(Accept)
    const structural = validateImetaTags(imeta, bases)
    if (structural !== undefined) return Effect.succeed(Reject(`invalid: ${structural}`))
    return Effect.promise(() => verifyImetaBlobs(imeta, bucket)).pipe(
      Effect.map((reason) => (reason === undefined ? Accept : Reject(`invalid: ${reason}`)))
    )
  }
  return createModule({
    id: "buzz-media",
    nips: [],
    description: "Buzz-compatible Blossom media: imeta tags must name stored blobs",
    kinds: [],
    policies: [policy],
  })
}
