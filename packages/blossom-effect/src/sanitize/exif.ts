/**
 * Location inside the binary metadata blocks images carry (stage 4): a TIFF
 * structure (EXIF), IPTC-IIM datasets and Photoshop image resources, plus XMP
 * packets through ./xmp.ts. The relay's `keep` check asks `blockHasLocation`;
 * the sanitizer's `keep` asks `blankBlock`.
 *
 * Location is:
 * - TIFF: a GPS IFD (tag 0x8825 GPSInfo, in ANY IFD reached) with at least one
 *   entry; an XMP packet (tag 0x02BC), IPTC block (0x83BB) or Photoshop block
 *   (0x8649) in any IFD that carries location; an embedded JPEG thumbnail
 *   (0x0201 offset, 0x0202 length) that carries location or metadata this
 *   check cannot read. The walk covers the IFD0 -> IFD1 chain and the Exif
 *   (0x8769), Interop (0xA005) and SubIFDs (0x014A) pointers. Both byte orders.
 *   A pointer (GPSInfo, Exif, Interop) that is not one LONG/IFD value, or a
 *   SubIFDs entry that is not LONG/IFD, is malformed: other readers honour the
 *   declared type and would find a different IFD than this walk.
 *   MakerNote (0x927C) is opaque vendor data and is accepted as is for now.
 * - IPTC: a non-blank record-2 location dataset: 2:26/2:27 content location,
 *   2:90 City, 2:92 Sub-location, 2:95 Province/State, 2:100/2:101 Country.
 * - Photoshop: resource 0x0404 (IPTC), 0x0422 (EXIF) or 0x0424 (XMP) that does.
 *
 * Blanking is length-preserving, so no offset in the file moves: a GPS IFD gets
 * an entry count of 0 and its entries and out-of-line values are zeroed (the
 * pointer stays, at an empty IFD); IPTC location values become spaces; XMP
 * properties become spaces. A thumbnail with location is not edited: the
 * whole EXIF block is dropped instead.
 *
 * Every read is bounds-checked; every IFD walk is cycle-guarded and capped at
 * 16 IFDs; nesting is capped at depth 4; and one call scans at most 256 blocks
 * and 4x its input in bytes (each distinct range once, memoized), so a block
 * that points at itself many times cannot fan out. A block over budget is
 * malformed: refused under `keep`, dropped by the sanitizer.
 */
import { metadataForbidden } from "../errors.js"
import { ascii, be16, be32, byteAt, startsWith } from "../validate/bytes.js"
import { blankXmpLocation, xmpHasLocation } from "./xmp.js"

/**
 * A metadata block: `tiff` is a bare TIFF header and IFDs; `exif` is the same
 * with an optional `Exif\0\0` prefix (JPEG APP1, some PNG eXIf and WebP EXIF
 * writers); `photoshop` is a run of image resource blocks (`8BIM...`).
 */
export type BlockKind = "tiff" | "exif" | "xmp" | "iptc" | "photoshop"

/** Internal: an embedded JPEG thumbnail, checked but never edited. */
type Kind = BlockKind | "thumb"

const MAX_DEPTH = 4
export const MAX_IFDS = 16
const MAX_BLOCKS = 256

export const XMP_SIG = "http://ns.adobe.com/xap/1.0/\0"
export const XMP_EXT_SIG = "http://ns.adobe.com/xmp/extension/\0"
export const PHOTOSHOP_SIG = "Photoshop 3.0\0"

/** Whether `payload` starts with `Exif\0` in any letter case (as exiftool matches it). */
const isExifSig = (payload: Uint8Array, at = 0): boolean => ascii(payload, at, at + 5).toLowerCase() === "exif\0"

/** Starts of a bare XMP packet (no Adobe namespace header), lower case. */
const BARE_XMP = ["<?xpacket", "<x:xmpmeta", "<rdf:rdf"]

/**
 * The metadata block a JPEG segment payload carries and where it starts, or
 * "ext" for an extended-XMP chunk. An APP1 holding a bare XMP packet (no
 * Adobe header) is XMP from its first byte.
 */
export const segmentBlock = (
  marker: number,
  payload: Uint8Array
): { readonly kind: BlockKind; readonly at: number } | "ext" | undefined => {
  if (marker === 0xe1) {
    if (isExifSig(payload)) return { kind: "exif", at: 0 }
    if (ascii(payload, 0, XMP_SIG.length) === XMP_SIG) return { kind: "xmp", at: XMP_SIG.length }
    if (ascii(payload, 0, XMP_EXT_SIG.length) === XMP_EXT_SIG) return "ext"
    const head = ascii(payload, 0, 16).toLowerCase()
    if (BARE_XMP.some((sig) => head.startsWith(sig))) return { kind: "xmp", at: 0 }
  } else if (marker === 0xed && ascii(payload, 0, PHOTOSHOP_SIG.length) === PHOTOSHOP_SIG) {
    return { kind: "photoshop", at: PHOTOSHOP_SIG.length }
  }
  return undefined
}

/** Lower case: the check ignores letter case. */
const HIDDEN_SIGNATURES = [
  "exif\0",
  "http://ns.adobe.com/xap/1.0/",
  "http://ns.adobe.com/xmp/extension/",
  "x:xmpmeta",
  "<?xpacket",
  "<rdf:rdf",
  "<exif:",
  PHOTOSHOP_SIG.toLowerCase(),
]

/**
 * Under `keep`, "refuse when unsure": a segment `segmentBlock` does not
 * recognise is accepted only when it carries no EXIF, XMP or Photoshop
 * signature anywhere, in any letter case (one that does could hide location
 * the check never sees).
 */
export const hidesMetadata = (payload: Uint8Array): boolean => {
  const text = ascii(payload, 0, payload.length).toLowerCase()
  return HIDDEN_SIGNATURES.some((sig) => text.includes(sig))
}

/** Bytes per value of each TIFF field type (1..13); unknown types are 0. */
export const TYPE_SIZE = [0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8, 4]

interface Nested {
  readonly kind: Kind
  readonly start: number
  readonly end: number
}

/** What a block holds: byte ranges to overwrite (with `fill`) and nested blocks. */
interface Scan {
  readonly fills: Array<readonly [start: number, end: number, fill: number]>
  readonly nested: Nested[]
}

const EMPTY: Scan = { fills: [], nested: [] }

/** Skip the `Exif\0` + pad prefix when present. */
export const exifTiffStart = (data: Uint8Array): number => (isExifSig(data) ? 6 : 0)

export interface Tiff {
  readonly b: Uint8Array
  readonly le: boolean
}

export const tiffHeader = (b: Uint8Array): Tiff | undefined => {
  if (b.length < 8) return undefined
  if (startsWith(b, [0x49, 0x49, 0x2a, 0x00])) return { b, le: true }
  if (startsWith(b, [0x4d, 0x4d, 0x00, 0x2a])) return { b, le: false }
  return undefined
}

export const u16 = (t: Tiff, at: number): number => (t.le ? byteAt(t.b, at) | (byteAt(t.b, at + 1) << 8) : be16(t.b, at))
export const u32 = (t: Tiff, at: number): number =>
  t.le
    ? (byteAt(t.b, at) | (byteAt(t.b, at + 1) << 8) | (byteAt(t.b, at + 2) << 16) | (byteAt(t.b, at + 3) << 24)) >>> 0
    : be32(t.b, at)

export interface Entry {
  readonly at: number
  readonly tag: number
  readonly type: number
  readonly count: number
  /** Where the value lives: inline at `at + 8` when it fits in 4 bytes. */
  readonly valueStart: number
  readonly valueEnd: number
}

/** The entries of the IFD at `off` and the next IFD's offset, or undefined when out of bounds. */
export const readIfd = (t: Tiff, off: number): { entries: Entry[]; next: number } | undefined => {
  if (off < 8 || off + 2 > t.b.length) return undefined
  const count = u16(t, off)
  const tableEnd = off + 2 + 12 * count
  if (tableEnd > t.b.length) return undefined
  const entries: Entry[] = []
  for (let j = 0; j < count; j++) {
    const at = off + 2 + 12 * j
    const type = u16(t, at + 2)
    const n = u32(t, at + 4)
    const size = (TYPE_SIZE[type] ?? 0) * n
    let valueStart = at + 8
    if (size > 4) {
      valueStart = u32(t, at + 8)
      if (valueStart + size > t.b.length) return undefined
    }
    entries.push({ at, tag: u16(t, at), type, count: n, valueStart, valueEnd: valueStart + size })
  }
  const next = tableEnd + 4 <= t.b.length ? u32(t, tableEnd) : 0
  return { entries, next }
}

/** A pointer entry holds IFD offsets: type LONG (4) or IFD (13). */
const isPointerType = (e: Entry): boolean => e.type === 4 || e.type === 13

/**
 * `lenient` (orientation only) keeps the old reading of an oddly typed
 * pointer instead of calling the block malformed, so `strip` results do not
 * depend on it.
 */
const scanTiff = (b: Uint8Array, lenient = false): (Scan & { readonly orientation: number }) | undefined => {
  const t = tiffHeader(b)
  if (t === undefined) return undefined
  const fills: Array<readonly [number, number, number]> = []
  const nested: Nested[] = []
  let orientation = 1
  const seen = new Set<number>()
  const queue: number[] = []
  const first = u32(t, 4)
  if (first !== 0) queue.push(first)
  while (queue.length > 0) {
    const off = queue.shift() ?? 0
    if (seen.has(off) || seen.size >= MAX_IFDS) return undefined
    seen.add(off)
    const ifd = readIfd(t, off)
    if (ifd === undefined) return undefined
    let thumbAt: number | undefined
    let thumbLen: number | undefined
    for (const e of ifd.entries) {
      if (!lenient && (e.tag === 0x8825 || e.tag === 0x8769 || e.tag === 0xa005) && (!isPointerType(e) || e.count !== 1)) {
        return undefined
      }
      if (!lenient && e.tag === 0x014a && !isPointerType(e)) return undefined
      if (e.tag === 0x8825) {
        const gpsOff = u32(t, e.at + 8)
        const gps = readIfd(t, gpsOff)
        if (gps === undefined) return undefined
        if (gps.entries.length > 0) {
          fills.push([gpsOff, gpsOff + 2 + 12 * gps.entries.length, 0])
          for (const g of gps.entries) if (g.valueStart !== g.at + 8) fills.push([g.valueStart, g.valueEnd, 0])
        }
      } else if (e.tag === 0x8769 || e.tag === 0xa005) {
        queue.push(u32(t, e.at + 8))
      } else if (e.tag === 0x014a && (e.type === 4 || e.type === 13)) {
        for (let k = 0; k < e.count; k++) queue.push(u32(t, e.valueStart + 4 * k))
      } else if (off === first && e.tag === 0x0112 && e.type === 3 && e.count === 1) {
        const v = u16(t, e.at + 8)
        orientation = v >= 1 && v <= 8 ? v : 1
      } else if (e.tag === 0x02bc || e.tag === 0x83bb || e.tag === 0x8649) {
        const size = (TYPE_SIZE[e.type] ?? 0) * e.count
        const kind: BlockKind = e.tag === 0x02bc ? "xmp" : e.tag === 0x83bb ? "iptc" : "photoshop"
        if (size > 0) nested.push({ kind, start: e.valueStart, end: e.valueStart + size })
      } else if (e.tag === 0x0201 && e.count === 1) {
        thumbAt = u32(t, e.at + 8)
      } else if (e.tag === 0x0202 && e.count === 1) {
        thumbLen = u32(t, e.at + 8)
      }
    }
    if (thumbAt !== undefined && thumbLen !== undefined && thumbLen > 0) {
      if (thumbAt + thumbLen > b.length) return undefined
      nested.push({ kind: "thumb", start: thumbAt, end: thumbAt + thumbLen })
    }
    if (ifd.next !== 0) queue.push(ifd.next)
  }
  return { fills, nested, orientation }
}

/**
 * An embedded JPEG thumbnail: its metadata segments up to the first scan. An
 * extended-XMP chunk or an unrecognised segment with a metadata signature is
 * malformed here (refuse when unsure).
 */
const scanThumb = (b: Uint8Array): Scan | undefined => {
  if (!startsWith(b, [0xff, 0xd8])) return undefined
  const nested: Nested[] = []
  let i = 2
  for (;;) {
    if (byteAt(b, i) !== 0xff) return undefined
    while (i < b.length && byteAt(b, i) === 0xff) i++
    if (i >= b.length) return undefined
    const marker = byteAt(b, i)
    i++
    if (marker === 0xd9 || marker === 0xda) return { fills: [], nested }
    if ((marker >= 0xd0 && marker <= 0xd7) || marker === 0x01) continue
    if (i + 2 > b.length) return undefined
    const len = be16(b, i)
    const end = i + len
    if (len < 2 || end > b.length) return undefined
    if ((marker >= 0xe0 && marker <= 0xef) || marker === 0xfe) {
      const payload = b.subarray(i + 2, end)
      const block = segmentBlock(marker, payload)
      if (block === "ext") return undefined
      if (typeof block === "object") nested.push({ kind: block.kind, start: i + 2 + block.at, end })
      else if (hidesMetadata(payload)) return undefined
    }
    i = end
  }
}

const LOCATION_DATASETS = new Set([26, 27, 90, 92, 95, 100, 101])

const isBlank = (b: Uint8Array, start: number, end: number): boolean => {
  for (let i = start; i < end; i++) if (b[i] !== 0x20 && b[i] !== 0x00) return false
  return true
}

const allZero = (b: Uint8Array, from: number): boolean => {
  for (let i = from; i < b.length; i++) if (b[i] !== 0) return false
  return true
}

const scanIptc = (b: Uint8Array): Scan | undefined => {
  const fills: Array<readonly [number, number, number]> = []
  let i = 0
  while (i < b.length) {
    if (b[i] === 0x00) return allZero(b, i) ? { fills, nested: [] } : undefined
    if (b[i] !== 0x1c || i + 5 > b.length) return undefined
    const record = byteAt(b, i + 1)
    const dataset = byteAt(b, i + 2)
    let len = be16(b, i + 3)
    let header = 5
    if ((len & 0x8000) !== 0) {
      const n = len & 0x7fff
      if (n === 0 || n > 4 || i + 5 + n > b.length) return undefined
      len = 0
      for (let k = 0; k < n; k++) len = len * 256 + byteAt(b, i + 5 + k)
      header = 5 + n
    }
    const start = i + header
    const end = start + len
    if (end > b.length) return undefined
    if (record === 2 && LOCATION_DATASETS.has(dataset) && !isBlank(b, start, end)) fills.push([start, end, 0x20])
    i = end
  }
  return { fills, nested: [] }
}

const RESOURCE_SIGS = new Set(["8BIM", "PHUT", "AgHg", "DCSR", "MeSa"])

const scanPhotoshop = (b: Uint8Array): Scan | undefined => {
  const nested: Nested[] = []
  let i = 0
  while (i < b.length) {
    if (!RESOURCE_SIGS.has(ascii(b, i, i + 4))) return allZero(b, i) ? { fills: [], nested } : undefined
    if (i + 7 > b.length) return undefined
    const id = be16(b, i + 4)
    const nameLen = byteAt(b, i + 6)
    const sizeAt = i + 6 + ((nameLen + 2) & ~1)
    if (sizeAt + 4 > b.length) return undefined
    const size = be32(b, sizeAt)
    const start = sizeAt + 4
    const end = start + size
    if (end > b.length) return undefined
    if (id === 0x0404) nested.push({ kind: "iptc", start, end })
    else if (id === 0x0422) nested.push({ kind: "exif", start, end })
    else if (id === 0x0424) nested.push({ kind: "xmp", start, end })
    i = end + (size & 1)
  }
  return { fills: [], nested }
}

const scan = (kind: Exclude<Kind, "xmp">, b: Uint8Array): Scan | undefined => {
  switch (kind) {
    case "tiff":
      return scanTiff(b)
    case "exif": {
      const at = exifTiffStart(b)
      const inner = scanTiff(b.subarray(at))
      if (inner === undefined) return undefined
      return {
        fills: inner.fills.map(([s, e, f]) => [s + at, e + at, f] as const),
        nested: inner.nested.map((n) => ({ kind: n.kind, start: n.start + at, end: n.end + at })),
      }
    }
    case "iptc":
      return scanIptc(b)
    case "photoshop":
      return scanPhotoshop(b)
    case "thumb":
      return scanThumb(b)
  }
}

/** One call's scan budget and memo (keyed by kind and absolute range). */
interface Budget {
  blocks: number
  bytes: number
  readonly maxBytes: number
  readonly has: Map<string, boolean | undefined>
  readonly blank: Map<string, Uint8Array | undefined>
}

const budget = (input: number): Budget => ({ blocks: 0, bytes: 0, maxBytes: 4 * input, has: new Map(), blank: new Map() })

/** Charge one block scan; false once the budget is spent. */
const charge = (ctx: Budget, length: number): boolean => {
  ctx.blocks++
  ctx.bytes += length
  return ctx.blocks <= MAX_BLOCKS && ctx.bytes <= ctx.maxBytes
}

/** undefined: malformed (or over budget). `abs` is where `b` starts in the top-level block. */
const has = (kind: Kind, b: Uint8Array, abs: number, depth: number, ctx: Budget): boolean | undefined => {
  const key = `${kind}:${abs}:${b.length}`
  if (ctx.has.has(key)) return ctx.has.get(key)
  const result = hasUncached(kind, b, abs, depth, ctx)
  ctx.has.set(key, result)
  return result
}

const hasUncached = (kind: Kind, b: Uint8Array, abs: number, depth: number, ctx: Budget): boolean | undefined => {
  if (!charge(ctx, b.length)) return undefined
  if (kind === "xmp") return xmpHasLocation(b)
  if (depth > MAX_DEPTH) return undefined
  const s = scan(kind, b) ?? (b.length === 0 ? EMPTY : undefined)
  if (s === undefined) return undefined
  if (s.fills.length > 0) return true
  for (const n of s.nested) {
    const inner = has(n.kind, b.subarray(n.start, n.end), abs + n.start, depth + 1, ctx)
    if (inner !== false) return inner
  }
  return false
}

/**
 * Whether a block carries location. A malformed block (bad TIFF header, an
 * IFD or value out of bounds, an IFD cycle, a truncated dataset, a thumbnail
 * it cannot read, over the scan budget) is refused with `metadataForbidden`:
 * it cannot be shown to be free of location.
 */
export const blockHasLocation = (kind: BlockKind, data: Uint8Array): boolean => {
  const result = has(kind, data, 0, 0, budget(data.length))
  if (result === undefined) throw metadataForbidden()
  return result
}

const blank = (kind: Kind, b: Uint8Array, abs: number, depth: number, ctx: Budget): Uint8Array | undefined => {
  const key = `${kind}:${abs}:${b.length}`
  if (ctx.blank.has(key)) return ctx.blank.get(key)
  const result = blankUncached(kind, b, abs, depth, ctx)
  ctx.blank.set(key, result)
  return result
}

const blankUncached = (kind: Kind, b: Uint8Array, abs: number, depth: number, ctx: Budget): Uint8Array | undefined => {
  // A thumbnail is never edited: one that is not clean drops the whole block.
  if (kind === "thumb") return has(kind, b, abs, depth, ctx) === false ? b : undefined
  if (!charge(ctx, b.length)) return undefined
  if (kind === "xmp") return blankXmpLocation(b)
  if (depth > MAX_DEPTH) return undefined
  const s = scan(kind, b) ?? (b.length === 0 ? EMPTY : undefined)
  if (s === undefined) return undefined
  if (s.fills.length === 0 && s.nested.length === 0) return b
  const out = b.slice()
  for (const n of s.nested) {
    const inner = blank(n.kind, b.subarray(n.start, n.end), abs + n.start, depth + 1, ctx)
    if (inner === undefined) return undefined
    out.set(inner, n.start)
  }
  for (const [start, end, fill] of s.fills) out.fill(fill, start, Math.min(end, out.length))
  return out
}

/**
 * The block with its location blanked in place (same length), or undefined
 * when it is malformed, over budget, has a thumbnail with location, or still
 * carries location afterwards (the caller then drops the whole container). A
 * block without location comes back as is.
 */
export const blankBlock = (kind: BlockKind, data: Uint8Array): Uint8Array | undefined => {
  const out = blank(kind, data, 0, 0, budget(data.length))
  if (out === undefined) return undefined
  return has(kind, out, 0, 0, budget(out.length)) === false ? out : undefined
}

/**
 * The EXIF orientation (tag 0x0112 in IFD0) of an `exif` block: 1..8, 1 when
 * absent or malformed. Read as before the stage-4 review (exact `Exif\0`
 * prefix, lenient pointers) so `strip` results do not change.
 */
export const exifOrientation = (data: Uint8Array): number =>
  scanTiff(data.subarray(ascii(data, 0, 5) === "Exif\0" ? 6 : 0), true)?.orientation ?? 1
