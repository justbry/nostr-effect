/**
 * The import door, Worker side: `/__import/*`.
 *
 * The relay has no way to load events that are not new: every input is a
 * WebSocket `EVENT` or the HTTP bridge, both behind the relay's policy, so a
 * replay would change ids (relay-signed 39xxx events are regenerated), skip
 * protected events and lose bans and members. The door loads rows as they are.
 *
 * It answers only while `RELAY_IMPORT_TOKEN` is bound with at least
 * {@link MIN_IMPORT_TOKEN_LENGTH} characters (the `staged` deploy; the `live`
 * deploy removes the token and the door is gone: 404). The Worker authenticates
 * the bearer in constant time, takes the tenant from `?tenant=` (it must be in
 * `ALLOWED_HOSTS`), and forwards the call to that tenant's Durable Object with
 * the internal marker the Worker itself sets. A marker the client sent is never
 * forwarded: the forwarded request is built from the content type and the body
 * only. The Durable Object side is DoImportDoor.ts.
 */
import { sha256 } from "@noble/hashes/sha256"
import type { Env } from "./NostrRelayDO.js"
import { stubFor } from "./Namespace.js"
import { INTERNAL_HEADER } from "./RelayAuthority.js"
import { hostnameOf, parseAllowedHosts, tenantKey } from "./Tenant.js"
import { MAX_CHUNK_BYTES } from "./DoSnapshot.js"

/** Every door path starts with this. */
export const IMPORT_PREFIX = "/__import/"

/** The door stays shut for a token shorter than this. */
export const MIN_IMPORT_TOKEN_LENGTH = 32

/** Largest request body the door reads: one chunk. */
export const MAX_IMPORT_BODY_BYTES = MAX_CHUNK_BYTES

/** The value the Worker puts in the internal marker on a door call. */
export const IMPORT_MARKER = "import"

export const isImportPath = (pathname: string): boolean => pathname.startsWith(IMPORT_PREFIX)

const NOT_FOUND = (): Response => new Response("not found", { status: 404 })

const json = (body: unknown, status: number): Response =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } })

/**
 * Whether `presented` equals `token`, in time that depends on neither value:
 * both are hashed to 32 bytes first, so the length of the token never shows,
 * and the digests are compared without an early exit.
 */
export const tokensEqual = (presented: string, token: string): boolean => {
  const encoder = new TextEncoder()
  const a = sha256(encoder.encode(presented))
  const b = sha256(encoder.encode(token))
  let diff = 0
  for (let i = 0; i < a.length; i += 1) diff |= (a[i] as number) ^ (b[i] as number)
  return diff === 0
}

const bearerOf = (request: Request): string | undefined => {
  const header = request.headers.get("authorization")
  if (header === null) return undefined
  const match = /^Bearer (.+)$/i.exec(header.trim())
  return match?.[1]
}

/** Reads the body up to `limit` bytes; undefined when it is larger. */
const readBounded = async (request: Request, limit: number): Promise<Uint8Array | undefined> => {
  const declared = Number(request.headers.get("content-length") ?? "")
  if (Number.isFinite(declared) && declared > limit) return undefined
  if (request.body === null) return new Uint8Array(0)
  const reader = request.body.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    total += value.byteLength
    if (total > limit) {
      await reader.cancel()
      return undefined
    }
    chunks.push(value)
  }
  const body = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    body.set(chunk, offset)
    offset += chunk.byteLength
  }
  return body
}

/**
 * Answers a request whose path starts with {@link IMPORT_PREFIX}. 404 without a
 * usable token (the door does not exist), 401 for a wrong or missing bearer, 400
 * for a missing tenant, 404 for a tenant outside `ALLOWED_HOSTS`, 413 for a
 * body over one chunk; anything else is the tenant's own answer.
 */
export const handleImportDoor = async (request: Request, env: Env): Promise<Response> => {
  const token = env.RELAY_IMPORT_TOKEN
  if (token === undefined || token.length < MIN_IMPORT_TOKEN_LENGTH) return NOT_FOUND()
  const presented = bearerOf(request)
  if (presented === undefined || !tokensEqual(presented, token)) {
    return new Response(JSON.stringify({ error: "unauthorized" }), {
      status: 401,
      headers: { "content-type": "application/json", "www-authenticate": "Bearer" },
    })
  }

  const url = new URL(request.url)
  const rawTenant = url.searchParams.get("tenant")
  if (rawTenant === null || hostnameOf(rawTenant) === "") return json({ error: "tenant is required" }, 400)
  const tenant = tenantKey(rawTenant)
  // The door never names a tenant the Worker would not serve. Without
  // ALLOWED_HOSTS every host is a tenant, so the door refuses rather than
  // create an object for any name a token holder types.
  const allowed = parseAllowedHosts(env.ALLOWED_HOSTS)
  if (allowed === undefined || !allowed.has(tenant)) return json({ error: "unknown tenant" }, 404)

  const route = url.pathname.slice(IMPORT_PREFIX.length)
  if (!/^[a-z-]+$/.test(route)) return NOT_FOUND()

  let body: Uint8Array | undefined
  if (request.method !== "GET" && request.method !== "HEAD") {
    body = await readBounded(request, MAX_IMPORT_BODY_BYTES)
    if (body === undefined) return json({ error: "body too large" }, 413)
  }

  // Built from nothing the client chose except the content type: a marker it
  // sent is dropped, and the one on this request is the Worker's own.
  const headers = new Headers({ [INTERNAL_HEADER]: IMPORT_MARKER })
  const contentType = request.headers.get("content-type")
  if (contentType !== null) headers.set("content-type", contentType)
  const forwarded = new Request(`https://${tenant}${IMPORT_PREFIX}${route}`, {
    method: request.method,
    headers,
    ...(body === undefined ? {} : { body }),
  })
  return stubFor(env, tenant).fetch(forwarded)
}
