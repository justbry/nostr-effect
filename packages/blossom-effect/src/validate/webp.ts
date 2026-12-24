import { invalidImage, locationForbidden, metadataForbidden } from "../errors.js"
import type { MetadataMode } from "../metadata.js"
import { blockHasLocation } from "../sanitize/exif.js"
import { webpKeepChunk } from "../sanitize/webp.js"
import { ascii, byteAt, le32 } from "./bytes.js"

/**
 * Under `keep`: an `EXIF` or `XMP ` chunk that carries location, or a chunk
 * outside the allow-list of `webpKeepChunk` (metadata forbidden).
 */
const checkLocation = (kind: string, data: Uint8Array, mode: MetadataMode, frame = false): void => {
  if (mode !== "keep") return
  const keep = webpKeepChunk(kind, frame)
  if (keep === "drop") throw metadataForbidden()
  if (keep !== "keep" && blockHasLocation(keep, data)) throw locationForbidden()
}

const validateWebpFrame = (payload: Uint8Array, mode: MetadataMode = "strip"): void => {
  if (payload.length < 16) throw invalidImage()
  let i = 16
  let sawAlpha = false
  let sawImage = false
  while (i < payload.length) {
    if (i + 8 > payload.length) throw invalidImage()
    const kind = ascii(payload, i, i + 4)
    const len = le32(payload, i + 4)
    const next = i + 8 + len + (len & 1)
    if (next > payload.length) throw invalidImage()
    i = next
    if (kind === "ALPH" && !sawAlpha && !sawImage) sawAlpha = true
    else if (kind === "VP8 " && !sawImage) sawImage = true
    else if (kind === "VP8L" && !sawAlpha && !sawImage) sawImage = true
    else if (kind === "ALPH" || kind === "VP8 " || kind === "VP8L") throw invalidImage()
    else if (mode !== "strip") checkLocation(kind, payload.subarray(next - len - (len & 1), next - (len & 1)), mode, true)
    else throw metadataForbidden()
  }
  if (!sawImage) throw invalidImage()
}

/**
 * WebP. `strip`: image, alpha and animation chunks only; no ICC, EXIF or XMP.
 * `keep-gps`: any chunk and VP8X flag. `keep`: the allow-list of
 * `webpKeepChunk` (image chunks, ICCP, EXIF, `XMP `); it refuses location in
 * EXIF and XMP chunks (top level and in frames) and any other chunk. The RIFF size must match in
 * every mode.
 */
export const validateWebp = (bytes: Uint8Array, mode: MetadataMode = "strip"): void => {
  if (bytes.length < 12 || ascii(bytes, 0, 4) !== "RIFF" || ascii(bytes, 8, 12) !== "WEBP") throw invalidImage()
  if (le32(bytes, 4) + 8 !== bytes.length) throw metadataForbidden()
  let i = 12
  while (i < bytes.length) {
    if (i + 8 > bytes.length) throw invalidImage()
    const kind = ascii(bytes, i, i + 4)
    const len = le32(bytes, i + 4)
    const start = i + 8
    const next = start + len + (len & 1)
    if (next > bytes.length) throw invalidImage()
    i = next
    if (mode !== "strip") {
      if (kind === "ANMF") validateWebpFrame(bytes.subarray(start, start + len), mode)
      else checkLocation(kind, bytes.subarray(start, start + len), mode)
      continue
    }
    if (!["VP8 ", "VP8L", "VP8X", "ALPH", "ANIM", "ANMF"].includes(kind)) throw metadataForbidden()
    if (kind === "VP8X") {
      if ((byteAt(bytes, start) & (0x20 | 0x08 | 0x04)) !== 0) throw metadataForbidden()
    } else if (kind === "ANMF") {
      validateWebpFrame(bytes.subarray(start, start + len))
    }
  }
}
