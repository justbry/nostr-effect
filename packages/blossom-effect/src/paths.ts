/**
 * Media URL paths: `/media/<sha256>[.ext|.thumb.jpg]` parsing and the local
 * media URL checks imeta validation uses. Moved verbatim from
 * src/relay/backends/cloudflare/DoMedia.ts (stage 1).
 */
import { MediaError } from "./errors.js"
import { isSafeExt } from "./validate/file.js"

/** Whether `s` is 64 lowercase hex characters. */
export const hasHex64 = (s: string | undefined): s is string => s !== undefined && /^[0-9a-f]{64}$/.test(s)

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

/** The HTTP media base (`<scheme>//<host>/media`) of a request URL. */
export const mediaBase = (url: URL): string => `${url.protocol}//${url.host}/media`

/** `/media/<hash>.<ext>` or `<hash>.thumb.jpg`, relative or under one of `bases`. */
export const isLocalMediaUrl = (value: string, bases: readonly string[]): boolean => {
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

/** The sha256 a media URL names, if its last `/media/` segment starts with one. */
export const hashInMediaUrl = (url: string): string | undefined => {
  const hash = url.split("/media/").pop()?.split(".")[0]
  return hasHex64(hash) ? hash : undefined
}

/** The extension of a `<hash>.<ext>` media URL; undefined for bare or thumb URLs. */
export const extInMediaUrl = (url: string): string | undefined => {
  const segments = (url.split("/media/").pop() ?? "").split(".")
  return segments.length === 2 ? segments[1] : undefined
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

/** Whether a request is for the media surface. */
export const isMediaRoute = (method: string, pathname: string): boolean =>
  (method === "PUT" && (pathname === "/upload" || pathname === "/media/upload")) ||
  ((method === "GET" || method === "HEAD") && pathname.startsWith("/media/"))

/**
 * Whether a request is a BUD-12 delete: `DELETE /<sha256>[.ext]` or
 * `DELETE /media/<sha256>[.ext]`. Kept apart from {@link isMediaRoute}, so a
 * host that serves only stage 1 media (the relay object under rollback) keeps
 * its answers.
 */
export const isDeleteRoute = (method: string, pathname: string): boolean =>
  method === "DELETE" && (pathname.startsWith("/media/") || /^\/[0-9a-f]{64}(\.|$)/.test(pathname))

/** The blob a delete names; 404 for anything that is not `[/media]/<sha256>[.ext]`. */
export const parseDeletePath = (pathname: string): { sha256: string; ext?: string } => {
  const rest = pathname.startsWith("/media/") ? pathname.slice("/media/".length) : pathname.slice(1)
  const path = parseMediaPath(rest)
  if (path.thumb) throw new MediaError(404, "not found")
  return path.ext === undefined ? { sha256: path.sha256 } : { sha256: path.sha256, ext: path.ext }
}
