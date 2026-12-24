/**
 * imeta validation for events that reference media: the structural check
 * (Buzz `validate_imeta_tags`) and the stored-blob check (Buzz
 * `verify_imeta_blobs`). Moved verbatim from
 * src/relay/backends/cloudflare/DoMedia.ts (stage 1); the NipModule that
 * applies them stays in the relay.
 */
import { extInMediaUrl, hasHex64, hashInMediaUrl, isLocalMediaUrl } from "./paths.js"

/** The stored-object head `verifyImetaBlobs` reads. */
export interface ImetaObjectHead {
  readonly key: string
  readonly size: number
  readonly customMetadata?: Record<string, string> | undefined
}

/** The slice of a blob bucket `verifyImetaBlobs` uses (an R2 bucket satisfies it). */
export interface ImetaBucket {
  head(key: string): Promise<ImetaObjectHead | null>
  list(options?: { prefix?: string; limit?: number }): Promise<{ objects: ReadonlyArray<{ key: string }> }>
}

export const ALLOWED_IMETA_KEYS = new Set([
  "url", "m", "x", "ox", "size", "dim", "blurhash", "alt", "thumb", "fallback", "duration", "bitrate", "image", "filename",
])
/**
 * `ox` (NIP-94: sha256 of the original before transformations) is a fork
 * addition (stage 4), optional; Buzz's list has no `ox`.
 */
export const SINGLETON_IMETA_KEYS = new Set([
  "url", "m", "x", "ox", "size", "dim", "blurhash", "thumb", "alt", "duration", "bitrate", "image", "filename",
])
export const MEDIA_MIMES = new Set(["image/jpeg", "image/png", "image/gif", "image/webp", "video/mp4"])
export const MIME_EXT: Record<string, string> = {
  "image/jpeg": "jpg", "image/png": "png", "image/gif": "gif", "image/webp": "webp", "video/mp4": "mp4",
}

export const isWellFormedMime = (mime: string): boolean =>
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
        case "ox":
          if (!hasHex64(value)) return "imeta ox must be a 64-char lowercase hex SHA-256"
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
  bucket: ImetaBucket
): Promise<string | undefined> => {
  const lookup = async (sha: string): Promise<{ head: ImetaObjectHead; meta: Record<string, string>; mime: string } | undefined> => {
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
