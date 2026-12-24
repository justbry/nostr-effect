/**
 * Content validation for Buzz-compatible media uploads.
 *
 * Ports the rules of `buzz-media/src/validation.rs` that a Worker can enforce
 * without native image or video codecs: magic-byte sniffing (the request
 * `Content-Type` is never trusted), the image and generic-file MIME policy,
 * size caps, the pixel-count bomb check, the metadata-free image allowlists
 * (JPEG, PNG, WebP, GIF) and the constrained H.264/AAC MP4 box allowlist.
 *
 * Not ported: thumbnail generation and blurhash (they need an image decoder).
 */

import { MediaError } from "../errors.js"
import type { MetadataMode } from "../metadata.js"
import { validateFileContent } from "./file.js"
import { validateImage } from "./image.js"
import { validateMp4 } from "./mp4.js"
import { looksLikeIsoBmff, sniff, type Sniffed } from "./sniff.js"

export { invalidImage, locationForbidden, MediaError, metadataForbidden, unauthorized } from "../errors.js"
export { BUZZ_LIMITS, DEFAULT_MAX_UPLOAD_BYTES, isSafeExt, serveInline, validateFileContent } from "./file.js"
export { validateImage } from "./image.js"
export { validateMp4, type VideoMeta } from "./mp4.js"
export { looksLikeIsoBmff, looksLikeMp4, sniff, type Sniffed } from "./sniff.js"

export interface Classified {
  readonly sniffed: Sniffed
  readonly extra: Record<string, string>
}

/**
 * Pick the video, image or generic-file pipeline from the bytes, never the
 * header. `mode` is the metadata the upload may keep (../metadata.ts); the
 * default, `strip`, is Buzz's rule.
 */
export const classify = (bytes: Uint8Array, legacyRoute: boolean, maxBytes: number, mode: MetadataMode = "strip"): Classified => {
  const kind = sniff(bytes.subarray(0, 4096))
  if (kind?.mime === "video/mp4" || looksLikeIsoBmff(bytes.subarray(0, 4096))) {
    const meta = validateMp4(bytes, maxBytes, mode)
    return {
      sniffed: { mime: "video/mp4", ext: "mp4" },
      extra: { duration: String(meta.durationSecs), dim: `${meta.width}x${meta.height}` },
    }
  }
  const full = sniff(bytes)
  if (full !== undefined && full.mime.startsWith("image/") && ["image/jpeg", "image/png", "image/gif", "image/webp"].includes(full.mime)) {
    const { sniffed, dim } = validateImage(bytes, full, maxBytes, mode)
    return { sniffed, extra: { dim } }
  }
  if (legacyRoute) throw new MediaError(415, `disallowed content type: ${full?.mime ?? "application/octet-stream"}`)
  return { sniffed: validateFileContent(bytes, maxBytes), extra: {} }
}

