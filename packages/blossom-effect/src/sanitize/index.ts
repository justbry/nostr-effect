/**
 * The media sanitizer (stage 4): make a file pass the relay's validator for a
 * metadata mode (../metadata.ts) before it is uploaded.
 *
 * - `strip`: remove every metadata segment, chunk, extension or box, so the
 *   result passes `validate(result, "strip")` (Buzz's rule). A photo whose
 *   EXIF orientation is not 1 comes back `needs-reencode`: without the EXIF it
 *   would show sideways, so the pixels must be rotated first (./canvas.ts),
 *   and the re-encoded file sanitized again.
 * - `keep`: keep everything but location (GPS IFD, XMP and IPTC place names),
 *   blanked in place so no offset moves. The result passes `validate(result, "keep")`.
 * - `keep-gps`: unchanged (bytes after the end marker aside, which every mode
 *   refuses); the structure is still checked.
 *
 * JPEG, PNG, WebP and GIF here; an MP4 is only validated (strip). Other types come back
 * unchanged. A structurally invalid image fails with its MediaError.
 * `originalSha256` (hex SHA-256 of the input) is for the NIP-94 `ox` tag.
 */
import { sha256 } from "@noble/hashes/sha256"
import { bytesToHex } from "@noble/hashes/utils"
import { Effect } from "effect"
import { MediaError } from "../errors.js"
import type { MetadataMode } from "../metadata.js"
import { validateGif } from "../validate/gif.js"
import { validateJpeg } from "../validate/jpeg.js"
import { validatePng } from "../validate/png.js"
import { BUZZ_LIMITS } from "../validate/file.js"
import { validateMp4 } from "../validate/mp4.js"
import { looksLikeIsoBmff, sniff } from "../validate/sniff.js"
import { validateWebp } from "../validate/webp.js"
import { sanitizeGif } from "./gif.js"
import { sanitizeJpeg, type SanitizedImage } from "./jpeg.js"
import { needsRotation } from "./orientation.js"
import { sanitizePng } from "./png.js"
import { sanitizeWebp } from "./webp.js"

export type Sanitized =
  | { readonly kind: "clean"; readonly bytes: Uint8Array; readonly mime: string; readonly originalSha256: string }
  | { readonly kind: "needs-reencode"; readonly orientation: number; readonly mime: string; readonly originalSha256: string }

export interface SanitizeOptions {
  /** The metadata the result may keep; `strip` by default. */
  readonly mode?: MetadataMode
}

const IMAGES: Record<string, readonly [(bytes: Uint8Array, mode: MetadataMode) => SanitizedImage, (bytes: Uint8Array, mode: MetadataMode) => void]> = {
  "image/jpeg": [sanitizeJpeg, validateJpeg],
  "image/png": [sanitizePng, validatePng],
  "image/webp": [sanitizeWebp, validateWebp],
  "image/gif": [sanitizeGif, validateGif],
}

const run = (bytes: Uint8Array, mode: MetadataMode, originalSha256: string): Sanitized => {
  const head = bytes.subarray(0, 4096)
  if (sniff(head)?.mime === "video/mp4" || looksLikeIsoBmff(head)) {
    // Videos are checked, not yet cleaned: an MP4 must already be metadata-free.
    validateMp4(bytes, BUZZ_LIMITS.video)
    return { kind: "clean", bytes, mime: "video/mp4", originalSha256 }
  }
  const mime = sniff(bytes)?.mime ?? "application/octet-stream"
  const image = IMAGES[mime]
  if (image === undefined) return { kind: "clean", bytes, mime, originalSha256 }
  const [clean, validate] = image
  const out = clean(bytes, mode)
  validate(out.bytes, mode)
  if (mode === "strip" && needsRotation(out.orientation)) {
    return { kind: "needs-reencode", orientation: out.orientation, mime, originalSha256 }
  }
  return { kind: "clean", bytes: out.bytes, mime, originalSha256 }
}

/**
 * Sanitize `bytes` for `options.mode` (default `strip`). Fails only with a
 * MediaError (an invalid image or video); anything else thrown is a defect.
 */
export const sanitize = (bytes: Uint8Array, options: SanitizeOptions = {}): Effect.Effect<Sanitized, MediaError> =>
  Effect.suspend(() => {
    const originalSha256 = bytesToHex(sha256(bytes))
    try {
      return Effect.succeed(run(bytes, options.mode ?? "strip", originalSha256))
    } catch (error) {
      if (error instanceof MediaError) return Effect.fail(error)
      throw error
    }
  })

export { reencodeMime, reencodeUpright, REENCODE_QUALITY, type CanvasEnv, type DecodedImage } from "./canvas.js"
export { blankBlock, blockHasLocation, exifOrientation, type BlockKind } from "./exif.js"
export { needsRotation, readOrientation } from "./orientation.js"
export { blankXmpLocation, xmpHasLocation } from "./xmp.js"
