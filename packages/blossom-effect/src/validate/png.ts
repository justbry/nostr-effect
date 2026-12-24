import { invalidImage, locationForbidden, metadataForbidden } from "../errors.js"
import type { MetadataMode } from "../metadata.js"
import { blockHasLocation } from "../sanitize/exif.js"
import { hexBlock, pngKeepChunk, pngText } from "../sanitize/png.js"
import { ascii, be32, byteAt, startsWith } from "./bytes.js"

const PNG_SNAPSHOT_KEYWORDS = ["buzz_agent_snapshot", "buzz_team_snapshot"]

const isSnapshotTextChunk = (payload: Uint8Array): boolean =>
  PNG_SNAPSHOT_KEYWORDS.some(
    (kw) => payload.length > kw.length && ascii(payload, 0, kw.length) === kw && byteAt(payload, kw.length) === 0
  )

const PNG_RENDERING_CHUNKS = new Set([
  "cHRM", "gAMA", "sBIT", "sRGB", "bKGD", "hIST", "tRNS", "sPLT", "acTL", "fcTL", "fdAT",
])

/**
 * Under `keep`: whether a chunk carries location (../sanitize/png.ts). A chunk
 * outside the allow-list is refused as metadata (metadata forbidden).
 */
const chunkHasLocation = (kind: string, data: Uint8Array): boolean => {
  const keep = pngKeepChunk(kind, data)
  if (keep.kind === "keep") return false
  if (keep.kind === "drop") throw metadataForbidden()
  if (keep.kind === "block") return blockHasLocation(keep.block, data)
  const text = pngText(kind, data)
  switch (text.kind) {
    case "none":
      return false
    case "opaque":
    case "location":
      return true
    case "plain":
      return blockHasLocation(text.block, data.subarray(text.start, text.end))
    case "hex":
      return blockHasLocation(text.block, hexBlock(data, text))
  }
}

/**
 * PNG. `strip`: critical chunks and rendering chunks only, plus one Buzz
 * snapshot tEXt. `keep-gps`: any chunk. `keep`: the allow-list of
 * `pngKeepChunk`; it refuses location in eXIf, XMP and raw-profile text
 * chunks and other text that names a place, a compressed text chunk (zTXt,
 * or compressed iTXt), which cannot be checked without an inflater, and any
 * chunk outside the allow-list (metadata forbidden). Every mode
 * requires IEND last with nothing after it.
 */
export const validatePng = (bytes: Uint8Array, mode: MetadataMode = "strip"): void => {
  if (!startsWith(bytes, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) throw invalidImage()
  let i = 8
  let sawIend = false
  let sawSnapshot = false
  while (i < bytes.length) {
    if (i + 12 > bytes.length) throw invalidImage()
    const len = be32(bytes, i)
    const kind = ascii(bytes, i + 4, i + 8)
    const end = i + 12 + len
    if (end > bytes.length) throw invalidImage()
    if (mode !== "strip") {
      if (mode === "keep" && chunkHasLocation(kind, bytes.subarray(i + 8, end - 4))) throw locationForbidden()
      i = end
      if (kind === "IEND") {
        sawIend = true
        break
      }
      continue
    }
    if (kind === "tEXt") {
      if (sawSnapshot || !isSnapshotTextChunk(bytes.subarray(i + 8, end - 4))) throw metadataForbidden()
      sawSnapshot = true
      i = end
      continue
    }
    if (["eXIf", "zTXt", "iTXt", "iCCP"].includes(kind)) throw metadataForbidden()
    const ancillary = (kind.charCodeAt(0) & 0x20) !== 0
    if (ancillary && !PNG_RENDERING_CHUNKS.has(kind)) throw metadataForbidden()
    i = end
    if (kind === "IEND") {
      sawIend = true
      break
    }
  }
  if (!sawIend || i !== bytes.length) throw metadataForbidden()
}
