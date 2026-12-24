/**
 * The image path: allowed raster types, size caps and the pixel-count bomb check.
 */
import { disallowed, invalidImage, MediaError, tooLarge } from "../errors.js"
import { ascii, be16, be32, byteAt, le16, le32, startsWith } from "./bytes.js"
import { BUZZ_LIMITS } from "./file.js"
import { validateGif } from "./gif.js"
import { validateJpeg } from "./jpeg.js"
import { validatePng } from "./png.js"
import type { MetadataMode } from "../metadata.js"
import type { Sniffed } from "./sniff.js"
import { validateWebp } from "./webp.js"

export const IMAGE_MIMES = new Set(["image/jpeg", "image/png", "image/gif", "image/webp"])

/** Pixel ceiling before decode (25 megapixels). */
export const MAX_PIXELS = 25_000_000

/**
 * Validate the image path: allowed raster type, per-type size cap, metadata-free
 * container, and pixel count. Returns the sniffed type and `WxH` dimensions.
 */
export const validateImage = (
  bytes: Uint8Array,
  kind: Sniffed,
  maxBytes: number,
  mode: MetadataMode = "strip"
): { sniffed: Sniffed; dim: string } => {
  if (!IMAGE_MIMES.has(kind.mime)) throw disallowed(kind.mime)
  const cap = Math.min(maxBytes, kind.mime === "image/gif" ? BUZZ_LIMITS.gif : BUZZ_LIMITS.image)
  if (bytes.length > cap) throw tooLarge()
  switch (kind.mime) {
    case "image/jpeg":
      validateJpeg(bytes, mode)
      break
    case "image/png":
      validatePng(bytes, mode)
      break
    case "image/webp":
      validateWebp(bytes, mode)
      break
    default:
      validateGif(bytes, mode)
  }
  const size = imageSize(bytes, kind.mime)
  if (size === undefined) throw invalidImage()
  if (size.width * size.height > MAX_PIXELS) throw new MediaError(413, "image dimensions too large")
  return { sniffed: kind, dim: `${size.width}x${size.height}` }
}

export const imageSize = (bytes: Uint8Array, mime: string): { width: number; height: number } | undefined => {
  if (mime === "image/png") {
    if (bytes.length < 24) return undefined
    return { width: be32(bytes, 16), height: be32(bytes, 20) }
  }
  if (mime === "image/gif") {
    if (bytes.length < 10) return undefined
    return { width: le16(bytes, 6), height: le16(bytes, 8) }
  }
  if (mime === "image/jpeg") {
    let i = 2
    while (i + 9 < bytes.length) {
      if (byteAt(bytes, i) !== 0xff) return undefined
      const marker = byteAt(bytes, i + 1)
      if (marker === 0xff) {
        i++
        continue
      }
      if (marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc) {
        return { height: be16(bytes, i + 5), width: be16(bytes, i + 7) }
      }
      i += 2 + be16(bytes, i + 2)
    }
    return undefined
  }
  // WebP: the first chunk after the RIFF header carries the canvas size.
  const fourcc = ascii(bytes, 12, 16)
  if (fourcc === "VP8X" && bytes.length >= 30) {
    const w = byteAt(bytes, 24) | (byteAt(bytes, 25) << 8) | (byteAt(bytes, 26) << 16)
    const h = byteAt(bytes, 27) | (byteAt(bytes, 28) << 8) | (byteAt(bytes, 29) << 16)
    return { width: w + 1, height: h + 1 }
  }
  if (fourcc === "VP8L" && bytes.length >= 25 && byteAt(bytes, 20) === 0x2f) {
    const bits = le32(bytes, 21)
    return { width: (bits & 0x3fff) + 1, height: ((bits >>> 14) & 0x3fff) + 1 }
  }
  if (fourcc === "VP8 " && bytes.length >= 30 && startsWith(bytes, [0x9d, 0x01, 0x2a], 23)) {
    return { width: le16(bytes, 26) & 0x3fff, height: le16(bytes, 28) & 0x3fff }
  }
  return undefined
}
