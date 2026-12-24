/**
 * PNG metadata: where location can live (shared with ../validate/png.ts) and
 * the sanitizer.
 *
 * Location carriers: `eXIf` (a TIFF block), and text chunks (`tEXt`, `zTXt`,
 * `iTXt`) keyed `XML:com.adobe.xmp` (XMP) or `Raw profile type exif|APP1|xmp|
 * iptc|8bim` (ImageMagick's hex-encoded profiles). A compressed carrier
 * (`zTXt`, or `iTXt` with the compression flag) is opaque: this package has no
 * inflater, so under `keep` the relay refuses it with `locationForbidden` and
 * the sanitizer drops the chunk.
 *
 * - `strip` keeps the critical chunks, the rendering chunks Buzz allows and the
 *   first Buzz snapshot `tEXt`; everything else goes (buzz-school's rule).
 * - `keep` keeps every chunk and blanks location in place (same length, CRC
 *   recomputed); a malformed or opaque carrier is dropped.
 * - `keep-gps` changes nothing.
 *
 * All modes drop bytes after IEND.
 */
import { invalidImage } from "../errors.js"
import type { MetadataMode } from "../metadata.js"
import { ascii, be32, byteAt, startsWith } from "../validate/bytes.js"
import { blankBlock, exifOrientation, type BlockKind } from "./exif.js"
import { concat, PHOTOSHOP_SIG, XMP_SIG, type SanitizedImage } from "./jpeg.js"

const PNG_SIG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]

const PNG_RENDERING_CHUNKS = new Set([
  "cHRM", "gAMA", "sBIT", "sRGB", "bKGD", "hIST", "tRNS", "sPLT", "acTL", "fcTL", "fdAT",
])

const SNAPSHOT_KEYWORDS = ["buzz_agent_snapshot", "buzz_team_snapshot"]

const isSnapshot = (data: Uint8Array): boolean =>
  SNAPSHOT_KEYWORDS.some((kw) => data.length > kw.length && ascii(data, 0, kw.length) === kw && byteAt(data, kw.length) === 0)

const CRC_TABLE = (() => {
  const t = new Uint32Array(256)
  for (let n = 0; n < 256; n++) {
    let c = n
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1
    t[n] = c >>> 0
  }
  return t
})()

/** CRC-32 (ISO 3309), as PNG computes it over a chunk's type and data. */
export const crc32 = (bytes: Uint8Array): number => {
  let c = 0xffffffff
  for (let i = 0; i < bytes.length; i++) c = (CRC_TABLE[(c ^ (bytes[i] ?? 0)) & 0xff] ?? 0) ^ (c >>> 8)
  return (c ^ 0xffffffff) >>> 0
}

/** Where a text chunk's location could be. Offsets are within the chunk data. */
export type PngText =
  | { readonly kind: "none" }
  /** A compressed location carrier: cannot be verified or blanked in place. */
  | { readonly kind: "opaque" }
  | { readonly kind: "plain"; readonly block: BlockKind; readonly start: number; readonly end: number }
  | { readonly kind: "hex"; readonly block: BlockKind; readonly skip: number; readonly digits: number[]; readonly length: number }

const XMP_KEY = "XML:com.adobe.xmp"
const RAW_PREFIX = "raw profile type "

const keyword = (data: Uint8Array): { key: string; next: number } | undefined => {
  const nul = data.indexOf(0)
  if (nul < 1 || nul > 79) return undefined
  return { key: ascii(data, 0, nul), next: nul + 1 }
}

const rawType = (key: string): string | undefined => {
  if (!key.toLowerCase().startsWith(RAW_PREFIX)) return undefined
  const type = key.slice(RAW_PREFIX.length).toLowerCase()
  return ["exif", "app1", "xmp", "iptc", "8bim"].includes(type) ? type : undefined
}

const isHex = (c: number): boolean => (c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x66) || (c >= 0x41 && c <= 0x46)
const HEX = "0123456789abcdef"
const hexValue = (c: number): number => (c <= 0x39 ? c - 0x30 : (c | 0x20) - 0x57)

/** Decode a hex profile's digits (positions in the chunk data). */
const decodeHex = (data: Uint8Array, digits: ReadonlyArray<number>, length: number): Uint8Array => {
  const out = new Uint8Array(length)
  for (let k = 0; k < length; k++) out[k] = (hexValue(byteAt(data, digits[2 * k] ?? 0)) << 4) | hexValue(byteAt(data, digits[2 * k + 1] ?? 0))
  return out
}

/** Which block a decoded raw profile is, and where it starts in the decoded bytes. */
const rawBlock = (type: string, decoded: Uint8Array): { block: BlockKind; skip: number } | undefined => {
  switch (type) {
    case "exif":
      return { block: "exif", skip: 0 }
    case "xmp":
      return { block: "xmp", skip: 0 }
    case "8bim":
      return { block: "photoshop", skip: 0 }
    case "iptc":
      if (ascii(decoded, 0, PHOTOSHOP_SIG.length) === PHOTOSHOP_SIG) return { block: "photoshop", skip: PHOTOSHOP_SIG.length }
      return ascii(decoded, 0, 4) === "8BIM" ? { block: "photoshop", skip: 0 } : { block: "iptc", skip: 0 }
    default:
      if (ascii(decoded, 0, 5) === "Exif\0") return { block: "exif", skip: 0 }
      if (ascii(decoded, 0, XMP_SIG.length) === XMP_SIG) return { block: "xmp", skip: XMP_SIG.length }
      return undefined
  }
}

/** Parse `\n<name>\n <length>\n<hex...>`; undefined when malformed. */
const parseRaw = (data: Uint8Array, from: number, type: string): PngText | undefined => {
  let i = from
  if (byteAt(data, i) !== 0x0a) return undefined
  i++
  while (i < data.length && byteAt(data, i) !== 0x0a) i++
  i++
  while (i < data.length && byteAt(data, i) === 0x20) i++
  let length = 0
  let any = false
  while (i < data.length && byteAt(data, i) >= 0x30 && byteAt(data, i) <= 0x39) {
    length = length * 10 + byteAt(data, i) - 0x30
    any = true
    i++
    if (length > data.length) return undefined
  }
  if (!any || byteAt(data, i) !== 0x0a) return undefined
  const digits: number[] = []
  for (i++; i < data.length && digits.length < 2 * length; i++) {
    const c = byteAt(data, i)
    if (isHex(c)) digits.push(i)
    else if (c !== 0x0a && c !== 0x0d && c !== 0x20) return undefined
  }
  if (digits.length < 2 * length) return undefined
  const resolved = rawBlock(type, decodeHex(data, digits, length))
  if (resolved === undefined) return { kind: "none" }
  return { kind: "hex", block: resolved.block, skip: resolved.skip, digits, length }
}

/** Classify a text chunk (`tEXt`, `zTXt`, `iTXt`) by the location it may carry. */
export const pngText = (kind: string, data: Uint8Array): PngText => {
  const kw = keyword(data)
  if (kw === undefined) return { kind: "none" }
  const raw = rawType(kw.key)
  const carrier = kw.key === XMP_KEY || raw !== undefined
  if (!carrier) return { kind: "none" }
  let textStart = kw.next
  if (kind === "zTXt") return { kind: "opaque" }
  if (kind === "iTXt") {
    if (byteAt(data, kw.next) !== 0) return { kind: "opaque" }
    const lang = data.indexOf(0, kw.next + 2)
    const translated = lang < 0 ? -1 : data.indexOf(0, lang + 1)
    if (translated < 0) return { kind: "opaque" }
    textStart = translated + 1
  }
  if (raw === undefined) return { kind: "plain", block: "xmp", start: textStart, end: data.length }
  return parseRaw(data, textStart, raw) ?? { kind: "opaque" }
}

/** The decoded block of a hex profile. */
export const hexBlock = (data: Uint8Array, text: Extract<PngText, { kind: "hex" }>): Uint8Array =>
  decodeHex(data, text.digits, text.length).subarray(text.skip)

/** A clean copy of a text chunk's data, or undefined to drop the chunk. */
const cleanText = (kind: string, data: Uint8Array): Uint8Array | undefined => {
  const text = pngText(kind, data)
  switch (text.kind) {
    case "none":
      return data
    case "opaque":
      return undefined
    case "plain": {
      const block = data.subarray(text.start, text.end)
      const clean = blankBlock(text.block, block)
      if (clean === undefined) return undefined
      const out = data.slice()
      out.set(clean, text.start)
      return out
    }
    case "hex": {
      const decoded = decodeHex(data, text.digits, text.length)
      const clean = blankBlock(text.block, decoded.subarray(text.skip))
      if (clean === undefined) return undefined
      decoded.set(clean, text.skip)
      const out = data.slice()
      for (let k = 0; k < text.length; k++) {
        const v = decoded[k] ?? 0
        const hi = text.digits[2 * k] ?? 0
        const lo = text.digits[2 * k + 1] ?? 0
        if (hexValue(byteAt(data, hi)) !== v >> 4) out[hi] = HEX.charCodeAt(v >> 4)
        if (hexValue(byteAt(data, lo)) !== (v & 15)) out[lo] = HEX.charCodeAt(v & 15)
      }
      return out
    }
  }
}

const chunk = (kind: string, data: Uint8Array): Uint8Array => {
  const out = new Uint8Array(data.length + 12)
  const view = new DataView(out.buffer)
  view.setUint32(0, data.length)
  for (let k = 0; k < 4; k++) out[4 + k] = kind.charCodeAt(k)
  out.set(data, 8)
  view.setUint32(8 + data.length, crc32(out.subarray(4, 8 + data.length)))
  return out
}

const sameBytes = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((v, k) => v === b[k])

export const sanitizePng = (bytes: Uint8Array, mode: MetadataMode): SanitizedImage => {
  if (!startsWith(bytes, PNG_SIG)) throw invalidImage()
  const parts: Uint8Array[] = [bytes.subarray(0, 8)]
  let changed = false
  let orientation = 0
  let sawSnapshot = false
  let i = 8
  while (i < bytes.length) {
    if (i + 12 > bytes.length) throw invalidImage()
    const len = be32(bytes, i)
    const kind = ascii(bytes, i + 4, i + 8)
    const end = i + 12 + len
    if (end > bytes.length) throw invalidImage()
    const whole = bytes.subarray(i, end)
    const data = bytes.subarray(i + 8, end - 4)
    if (kind === "eXIf" && orientation === 0) orientation = exifOrientation(data)
    let out: Uint8Array | undefined = whole
    if (mode === "strip") {
      const critical = (kind.charCodeAt(0) & 0x20) === 0
      const snapshot = kind === "tEXt" && !sawSnapshot && isSnapshot(data)
      if (snapshot) sawSnapshot = true
      if (!critical && !PNG_RENDERING_CHUNKS.has(kind) && !snapshot) out = undefined
    } else if (mode === "keep") {
      const clean = kind === "eXIf" ? blankBlock("exif", data) : ["tEXt", "zTXt", "iTXt"].includes(kind) ? cleanText(kind, data) : data
      if (clean === undefined) out = undefined
      else if (clean !== data && !sameBytes(clean, data)) out = chunk(kind, clean)
    }
    if (out !== whole) changed = true
    if (out !== undefined) parts.push(out)
    i = end
    if (kind === "IEND") break
  }
  if (i !== bytes.length) changed = true
  return { bytes: changed ? concat(parts) : bytes, orientation: orientation || 1 }
}
