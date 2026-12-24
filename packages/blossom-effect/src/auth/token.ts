/**
 * Blossom auth (kind:24242), Buzz Permissive (pre-NIP-FI) rules: 3600 s proof
 * window, optional `server` tag that must match when present.
 *
 * Ported verbatim from the DO relay lane's `DoMedia.ts`; the only behaviour
 * change is in `verifyEventSignature` (see `./event.ts`).
 */
import { MediaError, unauthorized } from "../errors.js"
import { verifyEventSignature, type BlossomAuthEvent } from "./event.js"

export { verifyEventSignature, verifySchnorr, type BlossomAuthEvent } from "./event.js"

export type AuthVerb = "upload" | "get" | "delete"

export const PROOF_WINDOW_SECS = 3600
export const FUTURE_SKEW_SECS = 5

/** Lowercase, drop a URL scheme and path, strip the default port and a trailing dot. */
export const normalizeServerHost = (value: string): string => {
  const afterScheme = value.includes("://") ? (value.split("://")[1] ?? "") : value
  let host = (afterScheme.split("/")[0] ?? "").toLowerCase()
  if (host.endsWith(".")) host = host.slice(0, -1)
  return host.replace(/:(80|443)$/, "")
}

/**
 * Decode `Authorization: Nostr <base64url|base64(JSON event)>`. Only checks that
 * the JSON is an object with a `tags` array; `verifyBlossomAuthEvent` checks the rest.
 */
export const extractBlossomAuth = (header: string | null): BlossomAuthEvent => {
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
    const event = JSON.parse(json) as BlossomAuthEvent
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
export const verifyBlossomAuthEvent = (event: BlossomAuthEvent, verb: AuthVerb, serverHost: string, nowSec: number): void => {
  if (!verifyEventSignature(event)) throw unauthorized()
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

/**
 * Read scope. A token with any `x` tag reads only the blobs those tags name
 * (a `server` tag beside them does not widen it, so a captured token for one
 * blob reads no other). A token with no `x` tag reads any blob on the host its
 * `server` tag names. Throws 403.
 */
export const verifyGetScope = (event: BlossomAuthEvent, sha256: string, serverHost: string): void => {
  const xs = event.tags.filter((t) => t[0] === "x")
  if (xs.length > 0) {
    if (!xs.some((t) => t[1] === sha256)) throw new MediaError(403, "insufficient scope")
    return
  }
  const want = normalizeServerHost(serverHost)
  const serverMatch = event.tags.some((t) => t[0] === "server" && t[1] !== undefined && normalizeServerHost(t[1]) === want)
  if (!serverMatch) throw new MediaError(403, "insufficient scope")
}
