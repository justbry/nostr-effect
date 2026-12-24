/**
 * PNG metadata: where location can live (shared with ../validate/png.ts) and
 * the sanitizer.
 *
 * Under `keep` the chunks are an allow-list (`pngKeepChunk`):
 * - critical chunks, animation chunks (acTL, fcTL, fdAT) and the standard
 *   ancillary chunks that hold only numbers (tRNS gAMA cHRM sRGB sBIT pHYs
 *   bKGD hIST tIME cICP mDCV cLLI oFFs, Apple's iDOT), plus iCCP and sPLT
 *   whose name must not name a place: kept as they are;
 * - `eXIf`: a TIFF block, rebuilt from the EXIF allow-list;
 * - text chunks (`tEXt`, `zTXt`, `iTXt`): one keyed `XML:com.adobe.xmp` (any
 *   letter case) is XMP, blanked; `Raw profile type exif|APP1|xmp|iptc|8bim`
 *   is ImageMagick's hex-encoded profile, decoded and blanked; any other text
 *   whose keyword is a location name or whose text names a place or position
 *   (`textHasLocation`) is location. A compressed text chunk (`zTXt`, or
 *   `iTXt` with the compression flag) is opaque: this package has no
 *   inflater. So is a raw profile whose hex is not exactly its declared
 *   length, whose declared length is over MAX_RAW_PROFILE, or whose APP1
 *   payload is not EXIF, XMP or a bare TIFF. A Buzz snapshot `tEXt` is kept.
 * - everything else (zxIf, exIf, tXMP, caBX, vpAg, any private chunk) is
 *   refused by the relay and dropped by the sanitizer.
 *
 * - `strip` keeps the critical chunks, the rendering chunks Buzz allows and the
 *   first Buzz snapshot `tEXt`; everything else goes (buzz-school's rule).
 * - `keep` cleans what it keeps to the block allow-lists of ./exif.ts (EXIF
 *   and raw profiles rebuilt, XMP blanked in place; CRC recomputed); a
 *   carrier that is location, malformed or opaque is dropped. Text over
 *   TEXT_CAP, or without a 1..79-byte keyword, is opaque.
 * - `keep-gps` changes nothing.
 *
 * All modes drop bytes after IEND.
 */
import { invalidImage } from "../errors.js"
import type { MetadataMode } from "../metadata.js"
import { ascii, be32, byteAt, startsWith } from "../validate/bytes.js"
import { blankBlock, exifOrientation, tiffHeader, type BlockKind } from "./exif.js"
import { isXmpLocationQName, TEXT_CAP, textHasLocation } from "./xmp.js"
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
  /** Compressed text (or a malformed carrier): cannot be verified or blanked in place. */
  | { readonly kind: "opaque" }
  /** Plain text whose keyword or text names a place or position. */
  | { readonly kind: "location" }
  | { readonly kind: "plain"; readonly block: BlockKind; readonly start: number; readonly end: number }
  /** A hex profile: its decoded bytes, and where its hex digits start in the chunk data. */
  | {
      readonly kind: "hex"
      readonly block: BlockKind
      readonly skip: number
      readonly decoded: Uint8Array
      readonly from: number
      /** Where the length line starts (after the name line). */
      readonly lengthAt: number
    }

/** Largest raw profile (decoded bytes) read; a larger one is opaque. */
export const MAX_RAW_PROFILE = 8 * 1024 * 1024

/** Ancillary chunks `keep` keeps as they are (numbers only; iCCP and sPLT also hold a name). */
const PNG_KEEP_CHUNKS = new Set([
  "tRNS", "gAMA", "cHRM", "sRGB", "iCCP", "sBIT", "pHYs", "bKGD", "hIST", "tIME", "cICP", "mDCV", "cLLI", "sPLT", "oFFs",
  "acTL", "fcTL", "fdAT", "iDOT",
])

/**
 * What `keep` does with a chunk: `keep` it as is, clean its `block` (eXIf),
 * read it as `text`, or `drop` it (not on the allow-list, or a name that
 * names a place).
 */
export type PngKeep = { readonly kind: "keep" } | { readonly kind: "block"; readonly block: BlockKind } | { readonly kind: "text" } | { readonly kind: "drop" }

export const pngKeepChunk = (kind: string, data: Uint8Array): PngKeep => {
  if ((kind.charCodeAt(0) & 0x20) === 0) return { kind: "keep" }
  if (kind === "eXIf") return { kind: "block", block: "exif" }
  if (kind === "tEXt" || kind === "zTXt" || kind === "iTXt") return { kind: "text" }
  if (!PNG_KEEP_CHUNKS.has(kind)) return { kind: "drop" }
  if (kind === "iCCP" || kind === "sPLT") {
    const nul = data.indexOf(0)
    if (textHasLocation(ascii(data, 0, nul < 0 ? Math.min(data.length, 80) : nul))) return { kind: "drop" }
  }
  return { kind: "keep" }
}

/** Matched in any letter case: exiftool shows a `xml:com.adobe.xmp` value whole. */
const XMP_KEY = "xml:com.adobe.xmp"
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

const isSpace = (c: number): boolean => c === 0x0a || c === 0x0d || c === 0x20 || c === 0x09 || c === 0x00

/**
 * Decode the hex run from `from`: exactly `2 * length` digits, separated only
 * by whitespace, and nothing but whitespace after them; undefined otherwise.
 */
const decodeHex = (data: Uint8Array, from: number, length: number): Uint8Array | undefined => {
  const out = new Uint8Array(length)
  let nibbles = 0
  for (let i = from; i < data.length; i++) {
    const c = byteAt(data, i)
    if (isHex(c)) {
      if (nibbles >= 2 * length) return undefined
      const k = nibbles >> 1
      out[k] = ((out[k] ?? 0) << 4) | hexValue(c)
      nibbles++
    } else if (!isSpace(c)) {
      return undefined
    }
  }
  return nibbles === 2 * length ? out : undefined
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
      if (ascii(decoded, 0, 5).toLowerCase() === "exif\0") return { block: "exif", skip: 0 }
      if (ascii(decoded, 0, XMP_SIG.length) === XMP_SIG) return { block: "xmp", skip: XMP_SIG.length }
      if (tiffHeader(decoded) !== undefined) return { block: "tiff", skip: 0 }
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
  const lengthAt = i
  while (i < data.length && byteAt(data, i) === 0x20) i++
  let length = 0
  let any = false
  while (i < data.length && byteAt(data, i) >= 0x30 && byteAt(data, i) <= 0x39) {
    length = length * 10 + byteAt(data, i) - 0x30
    any = true
    i++
    if (length > data.length || length > MAX_RAW_PROFILE) return undefined
  }
  if (!any || byteAt(data, i) !== 0x0a) return undefined
  const hexStart = i + 1
  const decoded = decodeHex(data, hexStart, length)
  if (decoded === undefined) return undefined
  const resolved = rawBlock(type, decoded)
  if (resolved === undefined) return undefined
  return { kind: "hex", block: resolved.block, skip: resolved.skip, decoded, from: hexStart, lengthAt }
}

/** Classify a text chunk (`tEXt`, `zTXt`, `iTXt`) by the location it may carry. */
export const pngText = (kind: string, data: Uint8Array): PngText => {
  const kw = keyword(data)
  // No keyword, or one over 79 bytes: not a text chunk a reader agrees on (some show it whole).
  if (kw === undefined) return { kind: "opaque" }
  const raw = rawType(kw.key)
  const carrier = kw.key.toLowerCase() === XMP_KEY || raw !== undefined
  if (!carrier) {
    if (kind === "tEXt" && isSnapshot(data)) return { kind: "none" }
    if (kind === "zTXt" || (kind === "iTXt" && byteAt(data, kw.next) !== 0)) return { kind: "opaque" }
    if (data.length > TEXT_CAP || isXmpLocationQName(kw.key) || textHasLocation(ascii(data, 0, data.length))) return { kind: "location" }
    return { kind: "none" }
  }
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
export const hexBlock = (_data: Uint8Array, text: Extract<PngText, { kind: "hex" }>): Uint8Array => text.decoded.subarray(text.skip)

/** A clean copy of a text chunk's data, or undefined to drop the chunk. */
const cleanText = (kind: string, data: Uint8Array): Uint8Array | undefined => {
  const text = pngText(kind, data)
  switch (text.kind) {
    case "none":
      return data
    case "opaque":
    case "location":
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
      const decoded = text.decoded.slice()
      const block = decoded.subarray(text.skip)
      const clean = blankBlock(text.block, block)
      if (clean === undefined) return undefined
      if (clean === block) return data
      if (clean.length !== block.length) {
        // A rebuilt block: write the profile again (length line, then 72 hex digits a line).
        const whole = new Uint8Array(text.skip + clean.length)
        whole.set(decoded.subarray(0, text.skip))
        whole.set(clean, text.skip)
        let hex = `${String(whole.length).padStart(8)}\n`
        for (let k = 0; k < whole.length; k++) hex += HEX.charAt((whole[k] ?? 0) >> 4) + HEX.charAt((whole[k] ?? 0) & 15) + (k % 36 === 35 ? "\n" : "")
        if (whole.length % 36 !== 0) hex += "\n"
        const tail = Uint8Array.from(hex, (ch) => ch.charCodeAt(0))
        const out = new Uint8Array(text.lengthAt + tail.length)
        out.set(data.subarray(0, text.lengthAt))
        out.set(tail, text.lengthAt)
        return out
      }
      decoded.set(clean, text.skip)
      // Rewrite only the digits whose nibble changed, walking the run again.
      const out = data.slice()
      let nibble = 0
      for (let i = text.from; i < data.length; i++) {
        const c = byteAt(data, i)
        if (!isHex(c)) continue
        const v = decoded[nibble >> 1] ?? 0
        const want = nibble & 1 ? v & 15 : v >> 4
        if (hexValue(c) !== want) out[i] = HEX.charCodeAt(want)
        nibble++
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
      const keep = pngKeepChunk(kind, data)
      const clean =
        keep.kind === "block" ? blankBlock(keep.block, data) : keep.kind === "text" ? cleanText(kind, data) : keep.kind === "keep" ? data : undefined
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
