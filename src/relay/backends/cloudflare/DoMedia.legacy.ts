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
import { verifyEvent, type Event as NostrEvent } from "../../../wrappers/pure.js"
import {
  DEFAULT_MAX_UPLOAD_BYTES,
  MediaError,
  isSafeExt,
  looksLikeIsoBmff,
  serveInline,
  sniff,
  unauthorized,
  validateFileContent,
  validateImage,
  validateMp4,
  type Sniffed,
} from "./DoMediaValidation.legacy.js"

export { DEFAULT_MAX_UPLOAD_BYTES, MediaError }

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

/** Buzz `BlobDescriptor`: the JSON an upload answers with. */
export interface BlobDescriptor {
  url: string
  sha256: string
  size: number
  type: string
  uploaded: number
  dim?: string
  duration?: number
}

/** Buzz upload limits: 30 uploads per key per minute, 2 in flight per key. */
export const UPLOAD_RATE_LIMIT = 30
export const UPLOAD_RATE_WINDOW_SECS = 60
export const UPLOAD_MAX_IN_FLIGHT = 2
const LIMITER_PRUNE_AT = 1_000

/** A 429 that tells the client how long to wait (`Retry-After` and `retry_after_secs`). */
export class RateLimitedError extends MediaError {
  constructor(
    message: string,
    readonly retryAfterSecs: number
  ) {
    super(429, message)
  }
}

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

  private prune(nowSec: number): void {
    const windowStart = nowSec - UPLOAD_RATE_WINDOW_SECS
    for (const [pubkey, times] of this.recent) {
      if (!times.some((t) => t > windowStart) && !this.inFlight.has(pubkey)) this.recent.delete(pubkey)
    }
  }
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

const requireMember = (ctx: MediaContext, request: Request, auth: NostrEvent): void => {
  if (ctx.isMember === undefined) return
  const attestation = { tag: request.headers.get("x-auth-tag"), createdAt: auth.created_at }
  if (!ctx.isMember(auth.pubkey, attestation)) throw new MediaError(403, "relay membership required")
}

type AuthVerb = "upload" | "get"

// =============================================================================
// Blossom auth (kind:24242)
// =============================================================================

const PROOF_WINDOW_SECS = 3600
const FUTURE_SKEW_SECS = 5

const hasHex64 = (s: string | undefined): s is string => s !== undefined && /^[0-9a-f]{64}$/.test(s)

/** Lowercase, drop a URL scheme and path, strip the default port and a trailing dot. */
export const normalizeServerHost = (value: string): string => {
  const afterScheme = value.includes("://") ? (value.split("://")[1] ?? "") : value
  let host = (afterScheme.split("/")[0] ?? "").toLowerCase()
  if (host.endsWith(".")) host = host.slice(0, -1)
  return host.replace(/:(80|443)$/, "")
}

/** Decode `Authorization: Nostr <base64url|base64(JSON event)>`. */
export const extractBlossomAuth = (header: string | null): NostrEvent => {
  if (header === null) throw unauthorized()
  if (!header.startsWith("Nostr ")) throw unauthorized()
  const token = header.slice("Nostr ".length)
  let json: string
  try {
    const std = token.replace(/-/g, "+").replace(/_/g, "/")
    const padded = std + "=".repeat((4 - (std.length % 4)) % 4)
    json = new TextDecoder().decode(Uint8Array.from(atob(padded), (c) => c.charCodeAt(0)))
  } catch {
    throw unauthorized()
  }
  try {
    const event = JSON.parse(json) as NostrEvent
    if (typeof event !== "object" || event === null || !Array.isArray(event.tags)) throw unauthorized()
    return event
  } catch {
    throw unauthorized()
  }
}

/**
 * Verify a kind:24242 proof for `verb`: signature, kind, non-empty content,
 * `t` tag, strictly-future `expiration`, `created_at` window, and `server`
 * binding. Throws 401 on any failure. Scope (`x`) is checked by the caller.
 */
export const verifyBlossomAuthEvent = (
  event: NostrEvent,
  verb: AuthVerb,
  serverHost: string,
  nowSec: number
): void => {
  if (!verifyEvent(event)) throw unauthorized()
  if (event.kind !== 24242) throw unauthorized()
  if (event.content.trim() === "") throw unauthorized()

  let tCount = 0
  let expiration = 0
  const servers: string[] = []
  for (const tag of event.tags) {
    const [name, value] = tag
    if (name === "t") {
      if (value !== undefined) {
        if (value !== verb) throw unauthorized()
        tCount++
      }
    } else if (name === "expiration") {
      if (value !== undefined) expiration = Number.parseInt(value, 10) || 0
    } else if (name === "server" && value !== undefined) {
      servers.push(value)
    }
  }
  if (tCount === 0) throw unauthorized()
  if (expiration === 0 || expiration <= nowSec) throw unauthorized()
  if (event.created_at > nowSec + FUTURE_SKEW_SECS) throw unauthorized()
  if (nowSec > event.created_at + PROOF_WINDOW_SECS) throw unauthorized()
  if (servers.length > 0) {
    const want = normalizeServerHost(serverHost)
    if (!servers.some((s) => normalizeServerHost(s) === want)) throw unauthorized()
  }
}

/** Read scope: an `x` tag naming this blob, or a `server` tag naming this host. */
const verifyGetScope = (event: NostrEvent, sha256: string, serverHost: string): void => {
  const xMatch = event.tags.some((t) => t[0] === "x" && t[1] === sha256)
  const want = normalizeServerHost(serverHost)
  const serverMatch = event.tags.some((t) => t[0] === "server" && t[1] !== undefined && normalizeServerHost(t[1]) === want)
  if (!xMatch && !serverMatch) throw new MediaError(403, "insufficient scope")
}

// =============================================================================
// Upload
// =============================================================================

const sha256Hex = async (bytes: Uint8Array): Promise<string> => {
  const digest = await crypto.subtle.digest("SHA-256", bytes)
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("")
}

/**
 * Buffer a request body, giving up past `maxBytes`. The cap holds while
 * reading, so a lying or absent Content-Length cannot grow memory unbounded.
 */
export const readBounded = async (body: ReadableStream<Uint8Array> | null, maxBytes: number): Promise<Uint8Array> => {
  if (body === null) return new Uint8Array(0)
  const reader = body.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    total += value.byteLength
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined)
      throw new MediaError(413, "file too large")
    }
    chunks.push(value)
  }
  const out = new Uint8Array(total)
  let at = 0
  for (const chunk of chunks) {
    out.set(chunk, at)
    at += chunk.byteLength
  }
  return out
}

interface Classified {
  readonly sniffed: Sniffed
  readonly extra: Record<string, string>
}

/** Pick the video, image or generic-file pipeline from the bytes, never the header. */
const classify = (bytes: Uint8Array, legacyRoute: boolean, maxBytes: number): Classified => {
  const kind = sniff(bytes.subarray(0, 4096))
  if (kind?.mime === "video/mp4" || looksLikeIsoBmff(bytes.subarray(0, 4096))) {
    const meta = validateMp4(bytes, maxBytes)
    return {
      sniffed: { mime: "video/mp4", ext: "mp4" },
      extra: { duration: String(meta.durationSecs), dim: `${meta.width}x${meta.height}` },
    }
  }
  const full = sniff(bytes)
  if (full !== undefined && full.mime.startsWith("image/") && ["image/jpeg", "image/png", "image/gif", "image/webp"].includes(full.mime)) {
    const { sniffed, dim } = validateImage(bytes, full, maxBytes)
    return { sniffed, extra: { dim } }
  }
  if (legacyRoute) throw new MediaError(415, `disallowed content type: ${full?.mime ?? "application/octet-stream"}`)
  return { sniffed: validateFileContent(bytes, maxBytes), extra: {} }
}

const mediaBase = (url: URL): string => `${url.protocol}//${url.host}/media`

const descriptorFrom = (url: URL, sha256: string, ext: string, meta: Record<string, string>): BlobDescriptor => {
  const descriptor: BlobDescriptor = {
    url: `${mediaBase(url)}/${sha256}.${ext}`,
    sha256,
    size: Number(meta.size ?? 0),
    type: meta.mime ?? "application/octet-stream",
    uploaded: Number(meta.uploaded ?? 0),
  }
  if (meta.dim) descriptor.dim = meta.dim
  if (meta.duration) descriptor.duration = Number(meta.duration)
  return descriptor
}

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
  auth: NostrEvent,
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

/** `<sha256>`, `<sha256>.<ext>` or `<sha256>.thumb.jpg`; anything else is a 404. */
export const parseMediaPath = (segment: string): { sha256: string; ext?: string; thumb: boolean } => {
  const parts = segment.split(".")
  const [hash, second, third] = parts
  if (!hasHex64(hash) || parts.length > 3) throw new MediaError(404, "not found")
  if (parts.length === 1) return { sha256: hash, thumb: false }
  if (parts.length === 2 && second !== undefined && isSafeExt(second)) return { sha256: hash, ext: second, thumb: false }
  if (parts.length === 3 && second === "thumb" && third === "jpg") return { sha256: hash, thumb: true }
  throw new MediaError(404, "not found")
}

/** Parse a single `Range: bytes=` value against `total`; undefined if unsatisfiable. */
export const parseByteRange = (range: string, total: number): [number, number] | undefined => {
  const m = /^bytes=(\d*)-(\d*)$/.exec(range)
  if (m === null) return undefined
  const [, startStr = "", endStr = ""] = m
  if (startStr === "") {
    const n = Number(endStr)
    if (!Number.isFinite(n) || n === 0 || total === 0) return undefined
    return [Math.max(total - n, 0), total - 1]
  }
  const start = Number(startStr)
  const end = endStr === "" ? Number.MAX_SAFE_INTEGER : Number(endStr)
  if (start > end) return undefined
  return [start, end]
}

/** Largest bytes returned by one 206 response (16 MiB). */
const MAX_RANGE_CHUNK = 16 * 1024 * 1024

const blobHeaders = (mime: string, extra: Record<string, string>): Record<string, string> => ({
  ...extra,
  "Content-Type": mime,
  "Content-Disposition": serveInline(mime) ? "inline" : "attachment",
  "Cache-Control": "private, max-age=31536000, immutable",
  "Content-Security-Policy": "default-src 'none'",
  "X-Content-Type-Options": "nosniff",
  "Accept-Ranges": "bytes",
})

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

/** Whether a request is for the media surface. */
export const isMediaRoute = (method: string, pathname: string): boolean =>
  (method === "PUT" && (pathname === "/upload" || pathname === "/media/upload")) ||
  ((method === "GET" || method === "HEAD") && pathname.startsWith("/media/"))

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
// imeta validation (events that reference media)
// =============================================================================

const ALLOWED_IMETA_KEYS = new Set([
  "url", "m", "x", "size", "dim", "blurhash", "alt", "thumb", "fallback", "duration", "bitrate", "image", "filename",
])
const SINGLETON_IMETA_KEYS = new Set([
  "url", "m", "x", "size", "dim", "blurhash", "thumb", "alt", "duration", "bitrate", "image", "filename",
])
const MEDIA_MIMES = new Set(["image/jpeg", "image/png", "image/gif", "image/webp", "video/mp4"])
const MIME_EXT: Record<string, string> = {
  "image/jpeg": "jpg", "image/png": "png", "image/gif": "gif", "image/webp": "webp", "video/mp4": "mp4",
}

/** `/media/<hash>.<ext>` or `<hash>.thumb.jpg`, relative or under one of `bases`. */
const isLocalMediaUrl = (value: string, bases: readonly string[]): boolean => {
  let rest: string | undefined
  if (value.startsWith("/media/")) rest = value.slice("/media/".length)
  else {
    const base = bases.find((b) => value.startsWith(`${b}/`))
    if (base !== undefined) rest = value.slice(base.length + 1)
  }
  if (rest === undefined || /[?#%]/.test(rest)) return false
  const parts = rest.split(".")
  const [hash, second, third] = parts
  if (!hasHex64(hash)) return false
  if (parts.length === 2) return second !== undefined && isSafeExt(second)
  return parts.length === 3 && second === "thumb" && third === "jpg"
}

const hashInMediaUrl = (url: string): string | undefined => {
  const hash = url.split("/media/").pop()?.split(".")[0]
  return hasHex64(hash) ? hash : undefined
}

const extInMediaUrl = (url: string): string | undefined => {
  const segments = (url.split("/media/").pop() ?? "").split(".")
  return segments.length === 2 ? segments[1] : undefined
}

const isWellFormedMime = (mime: string): boolean =>
  /^[^\s/\u0000-\u001f]+\/[^\s\u0000-\u001f]+$/.test(mime) && mime.length <= 255

/**
 * Structural imeta validation (Buzz `validate_imeta_tags`). Returns a
 * human-readable reason, or undefined when every tag is valid.
 */
export const validateImetaTags = (tags: ReadonlyArray<readonly string[]>, bases: readonly string[]): string | undefined => {
  for (const tag of tags) {
    if (tag[0] !== "imeta") return "only imeta tags allowed in media_tags"
    const seen = new Set<string>()
    let url = ""
    let x = ""
    let m = ""
    let thumb = ""
    let hasUrl = false
    let hasM = false
    let hasX = false
    let hasSize = false
    for (const part of tag.slice(1)) {
      const space = part.indexOf(" ")
      const key = space === -1 ? part : part.slice(0, space)
      const value = space === -1 ? "" : part.slice(space + 1)
      if (!ALLOWED_IMETA_KEYS.has(key)) return `disallowed imeta key: ${key}`
      if (SINGLETON_IMETA_KEYS.has(key)) {
        if (seen.has(key)) return `duplicate imeta key: ${key}`
        seen.add(key)
      }
      switch (key) {
        case "url":
          if (!isLocalMediaUrl(value, bases)) return "imeta url must be a local /media/ path"
          if (value.includes(".thumb.")) return "imeta url must not be a thumbnail path; use thumb field"
          url = value
          hasUrl = true
          break
        case "m":
          if (!isWellFormedMime(value)) return "imeta m must be a valid MIME type"
          m = value
          hasM = true
          break
        case "x":
          if (!hasHex64(value)) return "imeta x must be a 64-char lowercase hex SHA-256"
          x = value
          hasX = true
          break
        case "size":
          if (!/^\d+$/.test(value) || Number(value) <= 0) return "imeta size must be a positive integer"
          hasSize = true
          break
        case "thumb":
          if (!isLocalMediaUrl(value, bases) || !value.endsWith(".thumb.jpg")) {
            return "imeta thumb must be a local .thumb.jpg path"
          }
          thumb = value
          break
        case "duration": {
          const d = Number(value)
          if (value === "" || !Number.isFinite(d) || d <= 0) return "imeta duration must be a positive finite number"
          break
        }
        case "bitrate":
          if (!/^\d+$/.test(value) || Number(value) === 0) return "imeta bitrate must be a positive integer"
          break
        case "image": {
          if (!isLocalMediaUrl(value, bases)) return "imeta image must be a local /media/ path"
          if (value.includes(".thumb.")) return "imeta image must reference a standalone poster frame, not a thumbnail"
          if (!["jpg", "png", "gif", "webp"].includes(value.split(".").pop() ?? "")) {
            return "imeta image must reference an image file (jpg, png, gif, webp), not video"
          }
          break
        }
        case "filename":
          if (value === "" || value.length > 255) return "imeta filename must be 1-255 chars"
          if (/[/\\\u0000-\u001f\u007f]/.test(value)) {
            return "imeta filename must not contain path separators or control characters"
          }
          break
        default:
      }
    }
    if (!hasUrl || !hasM || !hasX || !hasSize) return "imeta tag must include url, m, x, and size"
    if (m !== "video/mp4") {
      for (const key of ["duration", "bitrate", "image"]) {
        if (seen.has(key)) return `imeta ${key} is only valid for video/mp4, not ${m}`
      }
    }
    const urlHash = hashInMediaUrl(url)
    if (urlHash !== undefined && urlHash !== x) return "imeta url hash does not match x"
    const urlExt = extInMediaUrl(url)
    if (urlExt !== undefined && MEDIA_MIMES.has(m) && urlExt !== MIME_EXT[m]) {
      return "imeta url extension does not match m"
    }
    if (thumb !== "") {
      const thumbHash = hashInMediaUrl(thumb)
      if (thumbHash !== undefined && thumbHash !== x) return "imeta thumb hash does not match x"
    }
  }
  return undefined
}

/**
 * Check every imeta tag references a stored blob whose MIME, size and
 * duration match the claim (Buzz `verify_imeta_blobs`).
 */
export const verifyImetaBlobs = async (
  tags: ReadonlyArray<readonly string[]>,
  bucket: MediaBucket
): Promise<string | undefined> => {
  const lookup = async (sha: string): Promise<{ head: MediaObjectHead; meta: Record<string, string>; mime: string } | undefined> => {
    const listed = await bucket.list({ prefix: `${sha}.`, limit: 1 })
    const key = listed.objects[0]?.key
    if (key === undefined) return undefined
    const head = await bucket.head(key)
    const meta = head?.customMetadata
    return head === null || meta?.mime === undefined ? undefined : { head, meta, mime: meta.mime }
  }

  for (const tag of tags) {
    const fields = new Map<string, string>()
    for (const part of tag.slice(1)) {
      const space = part.indexOf(" ")
      if (space !== -1) fields.set(part.slice(0, space), part.slice(space + 1))
    }
    const x = fields.get("x")
    if (x === undefined || x === "") continue
    const found = await lookup(x)
    if (found === undefined) return `imeta references nonexistent blob: ${x}`
    const { head, meta, mime } = found
    const m = fields.get("m")
    if (m !== undefined && m !== "" && mime !== m) {
      return `imeta m (${m}) does not match stored MIME (${mime})`
    }
    const size = Number(fields.get("size") ?? 0)
    if (size > 0 && head.size !== size) return `imeta size (${size}) does not match stored size (${head.size})`
    const duration = Number(fields.get("duration") ?? 0)
    if (meta.duration !== undefined && duration > 0 && Math.abs(duration - Number(meta.duration)) > 0.1) {
      return `imeta duration (${duration}) does not match stored duration (${meta.duration})`
    }
    // Thumbnails are served from the original, so any stored image has one.
    if (fields.get("thumb") !== undefined && !mime.startsWith("image/")) {
      return `imeta thumb references missing thumbnail: ${x}`
    }
    const image = fields.get("image")
    if (image !== undefined && image !== "") {
      const imageHash = hashInMediaUrl(image)
      if (imageHash === undefined) return `imeta image URL has no extractable hash: ${image}`
      const poster = await lookup(imageHash)
      if (poster === undefined) return `imeta image references nonexistent poster: ${imageHash}`
      if (!["image/jpeg", "image/png", "image/gif", "image/webp"].includes(poster.mime)) {
        return `imeta image poster MIME must be image type, got ${poster.mime}`
      }
      const urlExt = extInMediaUrl(image)
      if (urlExt !== undefined && urlExt !== poster.meta.ext) {
        return `imeta image extension (${urlExt}) does not match stored extension (${poster.meta.ext})`
      }
    }
  }
  return undefined
}

/** HTTP media bases (`http(s)://host/media`) for a list of relay URLs. */
export const mediaBasesFromRelayUrls = (relayUrls: readonly string[]): string[] =>
  relayUrls.flatMap((u) => {
    try {
      const parsed = new URL(u)
      const scheme = parsed.protocol === "wss:" || parsed.protocol === "https:" ? "https:" : "http:"
      return [`${scheme}//${parsed.host}/media`]
    } catch {
      return []
    }
  })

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
