import { invalidImage, metadataForbidden } from "../errors.js"
import { ascii, be32, byteAt, startsWith } from "./bytes.js"

const PNG_SNAPSHOT_KEYWORDS = ["buzz_agent_snapshot", "buzz_team_snapshot"]

const isSnapshotTextChunk = (payload: Uint8Array): boolean =>
  PNG_SNAPSHOT_KEYWORDS.some(
    (kw) => payload.length > kw.length && ascii(payload, 0, kw.length) === kw && byteAt(payload, kw.length) === 0
  )

const PNG_RENDERING_CHUNKS = new Set([
  "cHRM", "gAMA", "sBIT", "sRGB", "bKGD", "hIST", "tRNS", "sPLT", "acTL", "fcTL", "fdAT",
])

/** PNG: critical chunks and rendering chunks only, plus one Buzz snapshot tEXt. */
export const validatePng = (bytes: Uint8Array): void => {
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
