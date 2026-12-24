/**
 * BlossomClient (stage 4): the successor to nostr-effect's
 * `src/client/BlossomService.ts`, fixed against this package's server
 * (../server/handler.ts) and Buzz.
 *
 * What changed from BlossomService:
 *
 * - Upload sends `X-SHA-256` (BUD-11), which the server requires and which the
 *   signed `x` tag must name.
 * - Reads use `/media/<sha256>[.ext]` (Buzz) by default; `route: "root"` uses
 *   BUD-01 `/<sha256>[.ext]`.
 * - GET and HEAD are signed (`t=get`): Buzz requires a token for both.
 * - Every token carries a `server` tag naming the server host.
 * - The Authorization header is base64url without padding, UTF-8 safe.
 * - Status errors are typed, one Data.TaggedError per class, with the server's
 *   `{error}` message (e.g. 422 "metadata forbidden").
 * - 429 is retried after `Retry-After`, a bounded number of times.
 * - No silent unsigned requests: without a signer, or when signing fails, the
 *   operation fails before anything is sent.
 *
 * One fresh kind 24242 token per request (a retry signs a new one), each with
 * a random `nonce` tag so its id is unique, expiring
 * `tokenTtlSecs` (60) after the injected clock's now. `fetch`, the clock and
 * `sleep` are injected, so tests run the client against the real handler in
 * process.
 */
import { sha256 } from "@noble/hashes/sha256"
import { bytesToHex } from "@noble/hashes/utils"
import { Context, Data, Duration, Effect, Layer } from "effect"
import type { BlobDescriptor } from "../descriptor.js"
import { metadataTag, type MetadataMode } from "../metadata.js"

export type { BlobDescriptor } from "../descriptor.js"

// =============================================================================
// Signer
// =============================================================================

/** An unsigned nostr event. */
export interface EventTemplate {
  kind: number
  created_at: number
  content: string
  tags: string[][]
}

/** A signed nostr event. */
export interface SignedEvent extends EventTemplate {
  id: string
  pubkey: string
  sig: string
}

/** Signs the kind 24242 tokens (a NIP-07 extension, a NIP-46 bunker, a local key). */
export interface Signer {
  getPublicKey(): Promise<string>
  signEvent(event: EventTemplate): Promise<SignedEvent>
}

/** Blossom authorization event kind (BUD-02). */
export const BLOSSOM_AUTH_KIND = 24242

// =============================================================================
// Errors
// =============================================================================

interface StatusFields {
  readonly status: number
  /** The server's `{error}` message, else the status text. */
  readonly message: string
  readonly method: string
  readonly url: string
}

/** 401: the token was refused (bad signature, expired, wrong server, hash mismatch). */
export class BlossomUnauthorized extends Data.TaggedError("BlossomUnauthorized")<StatusFields> {}
/** 403: admission refused (not a member, banned) or the token's scope does not cover the blob. */
export class BlossomForbidden extends Data.TaggedError("BlossomForbidden")<StatusFields> {}
/** 404: no such blob (or route). */
export class BlossomNotFound extends Data.TaggedError("BlossomNotFound")<StatusFields> {}
/** 413: the upload is larger than the server accepts. */
export class BlossomTooLarge extends Data.TaggedError("BlossomTooLarge")<StatusFields> {}
/** 415: the content type is not allowed on this route. */
export class BlossomUnsupported extends Data.TaggedError("BlossomUnsupported")<StatusFields> {}
/** 422: the file was refused, e.g. "metadata forbidden", "location metadata forbidden", "invalid image". */
export class BlossomUnprocessable extends Data.TaggedError("BlossomUnprocessable")<StatusFields> {}
/** 429 after the last attempt (or a `Retry-After` longer than the client waits). */
export class BlossomRateLimited extends Data.TaggedError("BlossomRateLimited")<
  StatusFields & { readonly retryAfterSecs: number; readonly attempts: number }
> {}
/** 5xx. */
export class BlossomServerError extends Data.TaggedError("BlossomServerError")<StatusFields> {}
/** Any other non-2xx status (400, 416, ...). */
export class BlossomHttpError extends Data.TaggedError("BlossomHttpError")<StatusFields> {}
/** fetch itself failed (DNS, connection, abort) or the body could not be read. */
export class BlossomNetworkError extends Data.TaggedError("BlossomNetworkError")<{
  readonly message: string
  readonly method: string
  readonly url: string
  readonly cause: unknown
}> {}
/** No signer, or the signer failed or returned a malformed event. Nothing was sent. */
export class BlossomSignerError extends Data.TaggedError("BlossomSignerError")<{
  readonly message: string
  readonly cause?: unknown
}> {}
/** A bad argument (server URL, sha256, range). Nothing was sent. */
export class BlossomInvalidInput extends Data.TaggedError("BlossomInvalidInput")<{ readonly message: string }> {}
/** The server answered 2xx with something the client cannot trust (bad JSON, wrong hash). */
export class BlossomInvalidResponse extends Data.TaggedError("BlossomInvalidResponse")<{
  readonly message: string
  readonly url: string
}> {}

export type BlossomStatusError =
  | BlossomUnauthorized
  | BlossomForbidden
  | BlossomNotFound
  | BlossomTooLarge
  | BlossomUnsupported
  | BlossomUnprocessable
  | BlossomRateLimited
  | BlossomServerError
  | BlossomHttpError

export type BlossomError =
  | BlossomStatusError
  | BlossomNetworkError
  | BlossomSignerError
  | BlossomInvalidInput
  | BlossomInvalidResponse

// =============================================================================
// Options and results
// =============================================================================

/** `media`: `/media/<sha256>[.ext]` (Buzz, this package's server). `root`: BUD-01 `/<sha256>[.ext]`. */
export type BlobRoute = "media" | "root"

export interface BlossomClientDeps {
  /** Default `globalThis.fetch`. Always called with a Request. */
  readonly fetch?: (request: Request) => Promise<Response>
  /** Default signer; a per-call `signer` overrides it. Without either, every operation fails. */
  readonly signer?: Signer
  /** Unix time in seconds. Default `Date.now() / 1000`. */
  readonly now?: () => number
  /** Wait before a 429 retry. Default `Effect.sleep`. */
  readonly sleep?: (ms: number) => Promise<void>
  /** Token lifetime. Default 60 s. */
  readonly tokenTtlSecs?: number
  /** Attempts per request, counting the first; only 429 is retried. Default 3. */
  readonly maxAttempts?: number
  /** A `Retry-After` above this fails at once as BlossomRateLimited. Default 60 s. */
  readonly maxRetryAfterSecs?: number
  /** Route for get, head, range and delete. Default `media`. */
  readonly route?: BlobRoute
}

export interface CallOptions {
  readonly signer?: Signer
  readonly route?: BlobRoute
}

export interface UploadOptions {
  readonly signer?: Signer
  /** Content-Type sent. Default `application/octet-stream` (or the Blob's type). */
  readonly mime?: string
  /** Metadata the server is asked to keep; `strip` (default) adds no tag. */
  readonly metadata?: MetadataMode
  /** PUT `/media/upload` (Buzz's media-only route) instead of BUD-02 `/upload`. */
  readonly legacyMediaRoute?: boolean
}

export interface GetOptions extends CallOptions {
  /** Ask for `<sha256>.<ext>`; the server answers 404 when it differs from the stored ext. */
  readonly ext?: string
}

export interface RangeOptions extends GetOptions {
  readonly start: number
  /** Inclusive; omitted means to the end. The server may answer less (it caps a chunk). */
  readonly end?: number
}

export interface DeleteOptions extends CallOptions {
  /** Sign `["purge", "true"]`: remove the bytes now instead of moving them to trash. */
  readonly purge?: boolean
}

export interface BlobContent {
  readonly bytes: Uint8Array
  readonly type: string
}

export interface BlobRange extends BlobContent {
  readonly start: number
  readonly end: number
  readonly total: number
}

export type BlobHead =
  | { readonly exists: true; readonly size: number; readonly type: string }
  | { readonly exists: false }

// =============================================================================
// Service
// =============================================================================

export interface BlossomClient {
  /** PUT the bytes; the descriptor's sha256 is checked against the bytes. */
  readonly upload: (
    server: string,
    bytes: Uint8Array | Blob,
    options?: UploadOptions
  ) => Effect.Effect<BlobDescriptor, BlossomError>
  /** GET the whole blob; the bytes are checked against `sha`. */
  readonly get: (server: string, sha: string, options?: GetOptions) => Effect.Effect<BlobContent, BlossomError>
  /** HEAD the blob; 404 is `{ exists: false }`, any other refusal fails. */
  readonly head: (server: string, sha: string, options?: GetOptions) => Effect.Effect<BlobHead, BlossomError>
  /**
   * GET one byte range (206). A 206 part is NOT checked against `sha` (a part
   * cannot be hashed alone; verify the assembled blob yourself). A server
   * that ignores Range (200) sends the whole blob: it is checked against
   * `sha` like `get`, then sliced locally.
   */
  readonly getRange: (server: string, sha: string, options: RangeOptions) => Effect.Effect<BlobRange, BlossomError>
  /** BUD-12 DELETE; succeeds on 2xx (the server answers 204). */
  readonly delete: (server: string, sha: string, options?: DeleteOptions) => Effect.Effect<void, BlossomError>
}

export const BlossomClient = Context.Service<BlossomClient>("blossom-effect/BlossomClient")

// =============================================================================
// Pure helpers
// =============================================================================

const HEX64 = /^[0-9a-f]{64}$/

/** UTF-8 JSON, base64url without padding. */
export const encodeAuthHeader = (event: SignedEvent): string => {
  const bytes = new TextEncoder().encode(JSON.stringify(event))
  let binary = ""
  for (const b of bytes) binary += String.fromCharCode(b)
  return `Nostr ${btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")}`
}

/**
 * A NIP-92 `imeta` tag for an uploaded blob. `ox` is the NIP-94 sha256 of the
 * original before any transformation (the sanitizer's result carries it); it
 * must be 64 lowercase hex characters, else this throws a RangeError.
 */
export const imetaTag = (
  descriptor: BlobDescriptor,
  options: { readonly ox?: string; readonly alt?: string; readonly dim?: string } = {}
): string[] => {
  if (options.ox !== undefined && !HEX64.test(options.ox)) throw new RangeError("ox must be a lowercase hex sha256")
  const tag = ["imeta", `url ${descriptor.url}`, `m ${descriptor.type}`, `x ${descriptor.sha256}`]
  if (options.ox !== undefined) tag.push(`ox ${options.ox}`)
  tag.push(`size ${descriptor.size}`)
  const dim = options.dim ?? descriptor.dim
  if (dim !== undefined && dim !== "") tag.push(`dim ${dim}`)
  if (descriptor.duration !== undefined) tag.push(`duration ${descriptor.duration}`)
  if (options.alt !== undefined && options.alt !== "") tag.push(`alt ${options.alt}`)
  return tag
}

interface Server {
  /** `<scheme>//<host><prefix>` without a trailing slash. */
  readonly base: string
  /** The host the `server` tag names. */
  readonly host: string
}

const parseServer = (server: string): Effect.Effect<Server, BlossomInvalidInput> =>
  Effect.suspend(() => {
    let s = server.trim()
    if (/^wss:\/\//i.test(s)) s = `https://${s.slice(6)}`
    else if (/^ws:\/\//i.test(s)) s = `http://${s.slice(5)}`
    else if (/^[a-z][a-z0-9+.-]*:(?!\d)/i.test(s) && !/^https?:\/\//i.test(s)) {
      // Another scheme (`ftp://`, `javascript:`): never rewritten into an https URL.
      return Effect.fail(new BlossomInvalidInput({ message: `not an http(s) server URL: ${server}` }))
    } else if (!/^https?:\/\//i.test(s)) s = `https://${s}`
    let url: URL
    try {
      url = new URL(s)
    } catch {
      return Effect.fail(new BlossomInvalidInput({ message: `invalid server URL: ${server}` }))
    }
    if (url.host === "") return Effect.fail(new BlossomInvalidInput({ message: `invalid server URL: ${server}` }))
    const prefix = url.pathname.replace(/\/+$/, "")
    return Effect.succeed({ base: `${url.protocol}//${url.host}${prefix}`, host: url.host.toLowerCase() })
  })

const checkSha = (sha: string): Effect.Effect<string, BlossomInvalidInput> => {
  const lower = sha.toLowerCase()
  return HEX64.test(lower) ? Effect.succeed(lower) : Effect.fail(new BlossomInvalidInput({ message: `${sha} is not a sha256` }))
}

const checkExt = (ext: string | undefined): Effect.Effect<string, BlossomInvalidInput> =>
  ext === undefined
    ? Effect.succeed("")
    : /^[a-z0-9]{1,10}$/i.test(ext)
      ? Effect.succeed(`.${ext.toLowerCase()}`)
      : Effect.fail(new BlossomInvalidInput({ message: `invalid extension: ${ext}` }))

/**
 * 16 random bytes, hex. Every token carries one, so two requests built from
 * the same template in the same second still have distinct ids (BUD-12 delete
 * tokens are one-time: a repeated id is refused).
 */
const nonce = (): string => bytesToHex(crypto.getRandomValues(new Uint8Array(16)))

const blobPath = (route: BlobRoute, sha: string, ext: string): string => (route === "media" ? `/media/${sha}${ext}` : `/${sha}${ext}`)

/** The server's `{error}`, else the body text, else the status text. */
const errorMessage = async (response: Response, method: string): Promise<string> => {
  if (method === "HEAD") return response.statusText || `HTTP ${response.status}`
  const text = await response.text().catch(() => "")
  try {
    const parsed = JSON.parse(text) as { error?: unknown }
    if (typeof parsed?.error === "string") return parsed.error
  } catch {
    // not JSON
  }
  return text.trim().slice(0, 200) || response.statusText || `HTTP ${response.status}`
}

const statusError = (fields: StatusFields): BlossomStatusError => {
  const s = fields.status
  if (s === 401) return new BlossomUnauthorized(fields)
  if (s === 403) return new BlossomForbidden(fields)
  if (s === 404) return new BlossomNotFound(fields)
  if (s === 413) return new BlossomTooLarge(fields)
  if (s === 415) return new BlossomUnsupported(fields)
  if (s === 422) return new BlossomUnprocessable(fields)
  if (s >= 500) return new BlossomServerError(fields)
  return new BlossomHttpError(fields)
}

/** Seconds to wait: `Retry-After` (seconds or HTTP-date), else the body's `retry_after_secs`, else 1. */
const retryAfterSecs = (response: Response, bodyText: string, nowSec: number): number => {
  const header = response.headers.get("retry-after")?.trim()
  if (header !== undefined && header !== "") {
    if (/^\d+$/.test(header)) return Number(header)
    const date = Date.parse(header)
    if (!Number.isNaN(date)) return Math.max(0, Math.ceil(date / 1000 - nowSec))
  }
  try {
    const parsed = JSON.parse(bodyText) as { retry_after_secs?: unknown }
    if (typeof parsed?.retry_after_secs === "number" && parsed.retry_after_secs >= 0) return parsed.retry_after_secs
  } catch {
    // not JSON
  }
  return 1
}

const isDescriptor = (value: unknown): value is BlobDescriptor => {
  if (typeof value !== "object" || value === null) return false
  const d = value as Record<string, unknown>
  return (
    typeof d.url === "string" &&
    typeof d.sha256 === "string" &&
    typeof d.size === "number" &&
    typeof d.type === "string" &&
    typeof d.uploaded === "number"
  )
}

// =============================================================================
// Implementation
// =============================================================================

interface Send {
  readonly method: "PUT" | "GET" | "HEAD" | "DELETE"
  readonly url: string
  readonly server: Server
  readonly signer: Signer | undefined
  readonly verb: "upload" | "get" | "delete"
  readonly content: string
  /** The blob the token is scoped to (`x` tag). */
  readonly x: string
  /** Tags after `nonce` (metadata, purge). */
  readonly extra?: ReadonlyArray<string[]>
  readonly headers?: Record<string, string>
  readonly body?: Uint8Array<ArrayBuffer>
}

/** Build the client. Every dependency is optional; see {@link BlossomClientDeps}. */
export const makeBlossomClient = (deps: BlossomClientDeps = {}): BlossomClient => {
  const doFetch = deps.fetch ?? ((request: Request) => globalThis.fetch(request))
  const now = deps.now ?? (() => Math.floor(Date.now() / 1000))
  const ttl = deps.tokenTtlSecs ?? 60
  const maxAttempts = Math.max(1, deps.maxAttempts ?? 3)
  const maxWait = deps.maxRetryAfterSecs ?? 60
  const defaultRoute = deps.route ?? "media"
  const injectedSleep = deps.sleep
  const sleep = (secs: number): Effect.Effect<void> =>
    injectedSleep === undefined ? Effect.sleep(Duration.seconds(secs)) : Effect.promise(() => injectedSleep(secs * 1000))

  const sign = (req: Send): Effect.Effect<string, BlossomSignerError> =>
    Effect.gen(function* () {
      const signer = req.signer
      if (signer === undefined) {
        return yield* Effect.fail(new BlossomSignerError({ message: "a signer is required; refusing to send an unsigned request" }))
      }
      const createdAt = now()
      const template: EventTemplate = {
        kind: BLOSSOM_AUTH_KIND,
        created_at: createdAt,
        content: req.content,
        tags: [
          ["t", req.verb],
          ["x", req.x],
          ["server", req.server.host],
          ["expiration", String(createdAt + ttl)],
          ["nonce", nonce()],
          ...(req.extra ?? []).map((t) => [...t]),
        ],
      }
      const event = yield* Effect.tryPromise({
        try: () => signer.signEvent(template),
        catch: (cause) => new BlossomSignerError({ message: "signer failed", cause }),
      })
      if (
        typeof event !== "object" ||
        event === null ||
        typeof event.sig !== "string" ||
        event.sig === "" ||
        typeof event.pubkey !== "string" ||
        typeof event.id !== "string" ||
        event.kind !== BLOSSOM_AUTH_KIND
      ) {
        return yield* Effect.fail(new BlossomSignerError({ message: "signer returned a malformed event" }))
      }
      return encodeAuthHeader(event)
    })

  /** Sign, send, retry 429; resolves with a 2xx (or, when `allow404`, a 404) response. */
  const send = (req: Send, allow404 = false): Effect.Effect<Response, BlossomError> =>
    Effect.gen(function* () {
      for (let attempt = 1; ; attempt++) {
        const authorization = yield* sign(req)
        const request = new Request(req.url, {
          method: req.method,
          headers: { ...req.headers, Authorization: authorization },
          ...(req.body === undefined ? {} : { body: req.body }),
        })
        const response = yield* Effect.tryPromise({
          try: () => doFetch(request),
          catch: (cause) => new BlossomNetworkError({ message: `fetch failed: ${String(cause)}`, method: req.method, url: req.url, cause }),
        })
        if (response.ok || (allow404 && response.status === 404)) return response
        const fields = { status: response.status, method: req.method, url: req.url }
        if (response.status === 429) {
          const text = req.method === "HEAD" ? "" : yield* Effect.promise(() => response.text().catch(() => ""))
          const wait = retryAfterSecs(response, text, now())
          if (attempt < maxAttempts && wait <= maxWait) {
            yield* sleep(wait)
            continue
          }
          let message = response.statusText || "rate limited"
          try {
            const parsed = JSON.parse(text) as { error?: unknown }
            if (typeof parsed?.error === "string") message = parsed.error
          } catch {
            // not JSON
          }
          return yield* Effect.fail(new BlossomRateLimited({ ...fields, message, retryAfterSecs: wait, attempts: attempt }))
        }
        const message = yield* Effect.promise(() => errorMessage(response, req.method))
        return yield* Effect.fail(statusError({ ...fields, message }))
      }
    })

  const readBytes = (response: Response, method: string, url: string): Effect.Effect<Uint8Array, BlossomNetworkError> =>
    Effect.tryPromise({
      try: async () => new Uint8Array(await response.arrayBuffer()),
      catch: (cause) => new BlossomNetworkError({ message: "failed to read the response body", method, url, cause }),
    })

  const upload: BlossomClient["upload"] = (server, input, options = {}) =>
    Effect.gen(function* () {
      const target = yield* parseServer(server)
      const bytes =
        input instanceof Uint8Array
          ? new Uint8Array(input)
          : yield* Effect.tryPromise({
              try: async () => new Uint8Array(await input.arrayBuffer()),
              catch: () => new BlossomInvalidInput({ message: "could not read the Blob" }),
            })
      const hash = bytesToHex(sha256(bytes))
      const mime = options.mime ?? (input instanceof Uint8Array ? "" : input.type)
      const meta = metadataTag(options.metadata ?? "strip")
      const url = `${target.base}${options.legacyMediaRoute === true ? "/media/upload" : "/upload"}`
      const response = yield* send({
        method: "PUT",
        url,
        server: target,
        signer: options.signer ?? deps.signer,
        verb: "upload",
        content: `Upload ${hash}`,
        x: hash,
        extra: meta === undefined ? [] : [meta],
        headers: { "Content-Type": mime || "application/octet-stream", "X-SHA-256": hash },
        body: bytes,
      })
      const parsed = yield* Effect.tryPromise({
        try: () => response.json() as Promise<unknown>,
        catch: () => new BlossomInvalidResponse({ message: "upload answer is not JSON", url }),
      })
      if (!isDescriptor(parsed)) return yield* Effect.fail(new BlossomInvalidResponse({ message: "upload answer is not a blob descriptor", url }))
      if (parsed.sha256 !== hash) {
        return yield* Effect.fail(new BlossomInvalidResponse({ message: `server stored ${parsed.sha256}, sent ${hash}`, url }))
      }
      return parsed
    })

  const readRequest = (server: string, sha: string, options: GetOptions, method: "GET" | "HEAD", headers?: Record<string, string>) =>
    Effect.gen(function* () {
      const target = yield* parseServer(server)
      const hash = yield* checkSha(sha)
      const ext = yield* checkExt(options.ext)
      const url = `${target.base}${blobPath(options.route ?? defaultRoute, hash, ext)}`
      const req: Send = {
        method,
        url,
        server: target,
        signer: options.signer ?? deps.signer,
        verb: "get",
        content: `Get ${hash}`,
        x: hash,
        ...(headers === undefined ? {} : { headers }),
      }
      return { req, hash, url }
    })

  const get: BlossomClient["get"] = (server, sha, options = {}) =>
    Effect.gen(function* () {
      const { req, hash, url } = yield* readRequest(server, sha, options, "GET")
      const response = yield* send(req)
      const bytes = yield* readBytes(response, "GET", url)
      if (bytesToHex(sha256(bytes)) !== hash) return yield* Effect.fail(new BlossomInvalidResponse({ message: "blob does not hash to its sha256", url }))
      return { bytes, type: response.headers.get("content-type") ?? "application/octet-stream" }
    })

  const head: BlossomClient["head"] = (server, sha, options = {}) =>
    Effect.gen(function* () {
      const { req } = yield* readRequest(server, sha, options, "HEAD")
      const response = yield* send(req, true)
      if (response.status === 404) return { exists: false } as const
      return {
        exists: true,
        size: Number(response.headers.get("content-length") ?? "0"),
        type: response.headers.get("content-type") ?? "application/octet-stream",
      } as const
    })

  const getRange: BlossomClient["getRange"] = (server, sha, options) =>
    Effect.gen(function* () {
      const { start, end } = options
      if (!Number.isSafeInteger(start) || start < 0 || (end !== undefined && (!Number.isSafeInteger(end) || end < start))) {
        return yield* Effect.fail(new BlossomInvalidInput({ message: `invalid range ${start}-${end ?? ""}` }))
      }
      const { req, hash, url } = yield* readRequest(server, sha, options, "GET", { Range: `bytes=${start}-${end ?? ""}` })
      const response = yield* send(req)
      const bytes = yield* readBytes(response, "GET", url)
      const type = response.headers.get("content-type") ?? "application/octet-stream"
      if (response.status === 206) {
        const match = /^bytes (\d+)-(\d+)\/(\d+)$/.exec(response.headers.get("content-range") ?? "")
        if (match === null) return yield* Effect.fail(new BlossomInvalidResponse({ message: "206 without a valid Content-Range", url }))
        const [s, e, total] = [Number(match[1]), Number(match[2]), Number(match[3])]
        if (s !== start || e - s + 1 !== bytes.byteLength) {
          return yield* Effect.fail(new BlossomInvalidResponse({ message: "Content-Range does not match the request or body", url }))
        }
        return { bytes, type, start: s, end: e, total }
      }
      // 200: the server ignored Range and sent the whole blob, so it is checked
      // like `get`; then sliced locally. (A 206 part cannot be hashed alone.)
      if (bytesToHex(sha256(bytes)) !== hash) return yield* Effect.fail(new BlossomInvalidResponse({ message: "blob does not hash to its sha256", url }))
      const total = bytes.byteLength
      if (start >= total) {
        return yield* Effect.fail(new BlossomHttpError({ status: 416, message: "range not satisfiable", method: "GET", url }))
      }
      const last = Math.min(end ?? total - 1, total - 1)
      return { bytes: bytes.slice(start, last + 1), type, start, end: last, total }
    })

  const deleteBlob: BlossomClient["delete"] = (server, sha, options = {}) =>
    Effect.gen(function* () {
      const target = yield* parseServer(server)
      const hash = yield* checkSha(sha)
      const url = `${target.base}${blobPath(options.route ?? defaultRoute, hash, "")}`
      yield* send({
        method: "DELETE",
        url,
        server: target,
        signer: options.signer ?? deps.signer,
        verb: "delete",
        content: `Delete ${hash}`,
        x: hash,
        extra: options.purge === true ? [["purge", "true"]] : [],
      })
    })

  return { upload, get, head, getRange, delete: deleteBlob }
}

/** The client with default dependencies (global fetch, real clock, no default signer: pass one per call). */
export const BlossomClientLive: Layer.Layer<BlossomClient> = Layer.sync(BlossomClient, () => makeBlossomClient())

/** The client with these dependencies. */
export const layerBlossomClient = (deps: BlossomClientDeps): Layer.Layer<BlossomClient> =>
  Layer.sync(BlossomClient, () => makeBlossomClient(deps))
