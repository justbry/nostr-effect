/**
 * The binary metadata blocks images carry under `keep` (stage 4): a TIFF
 * structure (EXIF), IPTC-IIM datasets and Photoshop image resources, plus XMP
 * packets through ./xmp.ts and embedded JPEG thumbnails. Each is an
 * allow-list: what is not on it is not shown to be free of location, so the
 * relay's `keep` check (`blockHasLocation`) refuses it and the sanitizer's
 * `keep` (`blankBlock`) removes it.
 *
 * - TIFF: IFD0, its Exif IFD, the Exif IFD's Interop IFD and IFD1 (a JPEG
 *   thumbnail only), each holding only the tags of IFD0_TAGS, EXIF_TAGS,
 *   INTEROP_TAGS, IFD1_TAGS (camera, dates, exposure, lens, orientation,
 *   resolution, colour). Text values (BYTE, ASCII, UNDEFINED: ImageDescription,
 *   UserComment, XP*, Artist, Copyright, Software, Make, Model, LensModel, ...)
 *   must pass `textHasLocation` and be at most TEXT_CAP bytes; numeric values at
 *   most 16 values. Everything else goes: GPSInfo, MakerNote (dropped under
 *   `keep`; the owner may revisit), GeoTIFF tags, SubIFDs, IFD2+, strips and
 *   previews, embedded XMP/IPTC/Photoshop, unknown tags and field types
 *   (e.g. Exif 3.0's UTF-8, 129), duplicate tags. The check also refuses
 *   non-zero bytes no kept structure references (hidden data). The
 *   sanitizer REBUILDS the block from the kept entries (same byte order,
 *   entries sorted, values word-aligned, the thumbnail carried over, cleaned
 *   when it is not clean), so no offset can point at removed data.
 * - IPTC: only the datasets of IPTC_ALLOW, text checked; rebuilt.
 * - Photoshop: only `8BIM` resources of PS_ALLOW (IPTC 0x0404 cleaned,
 *   resolution, JPEG quality, the IPTC digest while the IPTC is unchanged,
 *   ...); thumbnails 0x0409/0x040C, EXIF/XMP resources and unknown ones go;
 *   rebuilt.
 * - Thumbnail: a whole JPEG walk under the image's segment allow-list
 *   (`keepSegment`), nested blocks checked the same way, nothing after EOI.
 *   The sanitizer drops every non-plain segment of a thumbnail that is not
 *   clean.
 *
 * Every read is bounds-checked; the structure is fixed (no IFD chains or
 * pointer lists are followed), so a scan is linear, and nesting is capped at
 * MAX_DEPTH.
 */
import { metadataForbidden } from "../errors.js"
import { ascii, be16, be32, byteAt, startsWith } from "../validate/bytes.js"
import { blankXmpLocation, TEXT_CAP, textHasLocation, xmpBlank, xmpHasLocation } from "./xmp.js"

/**
 * A metadata block: `tiff` is a bare TIFF header and IFDs; `exif` is the same
 * with an optional `Exif\0\0` prefix (JPEG APP1, some PNG eXIf and WebP EXIF
 * writers); `photoshop` is a run of image resource blocks (`8BIM...`).
 */
export type BlockKind = "tiff" | "exif" | "xmp" | "iptc" | "photoshop"

type Kind = BlockKind | "thumb"

const MAX_DEPTH = 4
export const MAX_IFDS = 16

export const XMP_SIG = "http://ns.adobe.com/xap/1.0/\0"
export const XMP_EXT_SIG = "http://ns.adobe.com/xmp/extension/\0"
export const PHOTOSHOP_SIG = "Photoshop 3.0\0"

/** Whether `payload` starts with `Exif\0` in any letter case (as exiftool matches it in PNG and WebP blocks). */
const isExifSig = (payload: Uint8Array, at = 0): boolean => ascii(payload, at, at + 5).toLowerCase() === "exif\0"

/**
 * What `keep` does with a JPEG segment: an allow-list. `plain` holds no
 * metadata that can carry location (JFIF, JFXX palette/RGB thumbnail, ICC
 * profile, Adobe colour); `block` is a metadata block parsed and cleaned
 * (`Exif\0` APP1, standard Adobe XMP APP1, `Photoshop 3.0` APP13); `ext` an
 * extended-XMP chunk; `comment` a COM segment (free text, scanned for
 * location words); `thumb` a JFXX JPEG thumbnail (checked, never edited).
 * Everything else (`unknown`: APP1 with another header, MPF, FPXR, GoPro
 * APP6, Ducky APP12, JUMBF/C2PA APP11, an old Photoshop APP13, ...) is
 * refused by the `keep` check and dropped by the sanitizer: it is not parsed,
 * so it cannot be shown to be free of location. Markers that are not APPn or
 * COM are image data (`plain`).
 */
export type KeepSegment =
  | { readonly kind: "plain" }
  | { readonly kind: "block"; readonly block: BlockKind; readonly at: number }
  | { readonly kind: "ext" }
  | { readonly kind: "comment" }
  | { readonly kind: "thumb"; readonly at: number }
  | { readonly kind: "unknown"; readonly what: string }

const PLAIN: KeepSegment = { kind: "plain" }

export const keepSegment = (marker: number, payload: Uint8Array): KeepSegment => {
  if (marker === 0xfe) return { kind: "comment" }
  if (marker < 0xe0 || marker > 0xef) return PLAIN
  switch (marker) {
    case 0xe0: {
      const sig = ascii(payload, 0, 5)
      if (sig === "JFIF\0") return PLAIN
      if (sig === "JFXX\0") {
        const code = byteAt(payload, 5)
        if (code === 0x10) return { kind: "thumb", at: 6 }
        if (code === 0x11 || code === 0x13) return PLAIN
      }
      break
    }
    case 0xe1:
      if (ascii(payload, 0, 5) === "Exif\0") return { kind: "block", block: "exif", at: 0 }
      if (ascii(payload, 0, XMP_SIG.length) === XMP_SIG) return { kind: "block", block: "xmp", at: XMP_SIG.length }
      if (ascii(payload, 0, XMP_EXT_SIG.length) === XMP_EXT_SIG) return { kind: "ext" }
      break
    case 0xe2:
      if (ascii(payload, 0, 12) === "ICC_PROFILE\0") return PLAIN
      break
    case 0xed:
      if (ascii(payload, 0, PHOTOSHOP_SIG.length) === PHOTOSHOP_SIG) return { kind: "block", block: "photoshop", at: PHOTOSHOP_SIG.length }
      break
    case 0xee:
      if (ascii(payload, 0, 5) === "Adobe") return PLAIN
      break
  }
  const sig = ascii(payload, 0, Math.min(payload.length, 32)).split("\0")[0] ?? ""
  return { kind: "unknown", what: `APP${marker - 0xe0} ${sig.replace(/[^\x20-\x7e]/g, "")}`.trim() }
}

/** Whether a COM segment's text names a place or a position. */
export const commentHasLocation = (payload: Uint8Array): boolean => payload.length > TEXT_CAP || textHasLocation(ascii(payload, 0, payload.length))

/** Bytes per value of each TIFF field type (1..13); unknown types are 0. */
export const TYPE_SIZE = [0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8, 4]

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

// =============================================================================
// Verdicts
// =============================================================================

/** `clean`: provably free of location; `location`: carries it; `metadata`: holds what is not on the allow-list; `bad`: malformed. */
type Verdict = "clean" | "location" | "metadata" | "bad"

const RANK: Record<Verdict, number> = { clean: 0, metadata: 1, location: 2, bad: 3 }
const worse = (a: Verdict, b: Verdict): Verdict => (RANK[b] > RANK[a] ? b : a)

// =============================================================================
// TIFF
// =============================================================================

const tags = (list: ReadonlyArray<number>): ReadonlySet<number> => new Set(list)

/** Baseline image tags kept in IFD0 and IFD1. */
const BASELINE = [
  0x0100, 0x0101, 0x0102, 0x0103, 0x0106, 0x0112, 0x0115, 0x011a, 0x011b, 0x011c, 0x0128, 0x013e, 0x013f, 0x0211, 0x0212,
  0x0213, 0x0214,
]

/** IFD0: baseline, ImageDescription, Make, Model, Software, DateTime, Artist, Copyright, XP*, the Exif IFD pointer. */
const IFD0_TAGS = tags([...BASELINE, 0x010e, 0x010f, 0x0110, 0x0131, 0x0132, 0x013b, 0x8298, 0x8769, 0x9c9b, 0x9c9c, 0x9c9d, 0x9c9e, 0x9c9f])

/** IFD1: baseline and the JPEG thumbnail (JPEGInterchangeFormat / Length). */
const IFD1_TAGS = tags([...BASELINE, 0x0201, 0x0202])

/** The Exif IFD's standard photographic tags and the Interop pointer. */
const EXIF_TAGS = tags([
  0x829a, 0x829d, 0x8822, 0x8827, 0x8830, 0x8831, 0x8832, 0x8833, 0x9000, 0x9003, 0x9004, 0x9010, 0x9011, 0x9012, 0x9101,
  0x9102, 0x9201, 0x9202, 0x9203, 0x9204, 0x9205, 0x9206, 0x9207, 0x9208, 0x9209, 0x920a, 0x9286, 0x9290, 0x9291, 0x9292,
  0xa000, 0xa001, 0xa002, 0xa003, 0xa005, 0xa20e, 0xa20f, 0xa210, 0xa217, 0xa300, 0xa301, 0xa401, 0xa402, 0xa403, 0xa404,
  0xa405, 0xa406, 0xa407, 0xa408, 0xa409, 0xa40a, 0xa40c, 0xa432, 0xa433, 0xa434, 0xa460, 0xa500,
])

/** Interop: InteropIndex and InteropVersion. */
const INTEROP_TAGS = tags([0x0001, 0x0002])

/** Most values a numeric entry may hold. */
const MAX_NUMBERS = 16

const latin1 = (b: Uint8Array): string => {
  let out = ""
  for (let i = 0; i < b.length; i += 8192) out += String.fromCharCode(...b.subarray(i, i + 8192))
  return out
}

/** Whether a text-like value names a place: read as bytes with NULs removed (UCS-2 of ASCII) and as NUL-separated strings. */
const bytesHaveLocation = (v: Uint8Array): boolean => {
  if (v.length > TEXT_CAP) return true
  const s = latin1(v)
  return textHasLocation(s.replace(/\0/g, "")) || textHasLocation(s.replace(/\0/g, " "))
}

const isPointer = (e: Entry): boolean => (e.type === 4 || e.type === 13) && e.count === 1
/** One SHORT or LONG (thumbnail offset and length). */
const isOneNumber = (e: Entry): boolean => (e.type === 3 || e.type === 4) && e.count === 1
const numberOf = (t: Tiff, e: Entry): number => (e.type === 3 ? u16(t, e.at + 8) : u32(t, e.at + 8))

/** The allowed entries of an IFD; `note` gets what is not. */
const keepEntries = (t: Tiff, entries: ReadonlyArray<Entry>, allow: ReadonlySet<number>, note: (v: Verdict) => void): Entry[] => {
  const kept: Entry[] = []
  const seen = new Set<number>()
  for (const e of entries) {
    const typeOk = (e.type >= 1 && e.type <= 12) || (e.type === 13 && (e.tag === 0x8769 || e.tag === 0xa005))
    if (!typeOk || !allow.has(e.tag) || seen.has(e.tag)) {
      note(e.tag === 0x8825 ? "location" : "metadata")
      continue
    }
    if (e.type === 1 || e.type === 2 || e.type === 7) {
      if (bytesHaveLocation(t.b.subarray(e.valueStart, e.valueEnd))) {
        note("location")
        continue
      }
    } else if (e.count > MAX_NUMBERS) {
      note("metadata")
      continue
    }
    seen.add(e.tag)
    kept.push(e)
  }
  return kept
}

interface KeptIfd {
  readonly off: number
  /** Table and next-pointer end, clamped to the block. */
  readonly end: number
  readonly entries: Entry[]
  /** Every entry as read (for the hidden-bytes check). */
  readonly all: ReadonlyArray<Entry>
}

interface TiffKeep {
  readonly t: Tiff
  readonly verdict: Verdict
  readonly ifd0: KeptIfd
  readonly exif?: KeptIfd | undefined
  readonly interop?: KeptIfd | undefined
  readonly ifd1?: KeptIfd | undefined
  /** The thumbnail's range in the block, and its bytes to write (cleaned when it was not clean). */
  readonly thumb?: { readonly start: number; readonly end: number; readonly bytes: Uint8Array } | undefined
}

const ifdAt = (t: Tiff, off: number, allow: ReadonlySet<number>, note: (v: Verdict) => void): (KeptIfd & { next: number }) | undefined => {
  const r = readIfd(t, off)
  if (r === undefined) return undefined
  return { off, end: Math.min(off + 2 + 12 * r.entries.length + 4, t.b.length), entries: keepEntries(t, r.entries, allow, note), all: r.entries, next: r.next }
}

/** Follow a one-IFD pointer entry of `from` (removed from it when it cannot be followed). */
const follow = (t: Tiff, from: KeptIfd, tag: number, allow: ReadonlySet<number>, note: (v: Verdict) => void): KeptIfd | undefined => {
  const k = from.entries.findIndex((e) => e.tag === tag)
  const e = from.entries[k]
  if (e === undefined) return undefined
  const ifd = isPointer(e) ? ifdAt(t, u32(t, e.at + 8), allow, note) : undefined
  if (ifd === undefined) {
    note("metadata")
    from.entries.splice(k, 1)
    return undefined
  }
  if (ifd.next !== 0) note("metadata")
  return ifd
}

const parseTiff = (b: Uint8Array, depth: number, clean: boolean): TiffKeep | undefined => {
  const t = tiffHeader(b)
  if (t === undefined) return undefined
  let verdict: Verdict = "clean"
  const note = (v: Verdict): void => {
    verdict = worse(verdict, v)
  }
  const ifd0 = ifdAt(t, u32(t, 4), IFD0_TAGS, note)
  if (ifd0 === undefined) return undefined
  const exif = follow(t, ifd0, 0x8769, EXIF_TAGS, note)
  const interop = exif === undefined ? undefined : follow(t, exif, 0xa005, INTEROP_TAGS, note)
  let ifd1: KeptIfd | undefined
  let thumb: TiffKeep["thumb"]
  if (ifd0.next !== 0) {
    const r = ifdAt(t, ifd0.next, IFD1_TAGS, note)
    if (r === undefined) note("metadata")
    else {
      if (r.next !== 0) note("metadata")
      ifd1 = r
      const at = r.entries.find((e) => e.tag === 0x0201)
      const len = r.entries.find((e) => e.tag === 0x0202)
      const start = at !== undefined && isOneNumber(at) ? numberOf(t, at) : -1
      const length = len !== undefined && isOneNumber(len) ? numberOf(t, len) : -1
      if (start >= 8 && length > 0 && start + length <= b.length) {
        const bytes = b.subarray(start, start + length)
        const v = thumbKeep(bytes, depth + 1)
        note(v)
        const out = v === "clean" || !clean ? bytes : thumbClean(bytes, depth + 1)
        if (out !== undefined) thumb = { start, end: start + length, bytes: out }
      } else note("metadata")
    }
  }
  return { t, verdict: verdict as Verdict, ifd0, exif, interop, ifd1, thumb }
}

/** Whether every byte of the block outside the structures a reader follows is zero (no hidden data). */
const noHiddenBytes = (p: TiffKeep): boolean => {
  const ranges: Array<readonly [number, number]> = [[0, 8]]
  for (const ifd of [p.ifd0, p.exif, p.interop, p.ifd1]) {
    if (ifd === undefined) continue
    ranges.push([ifd.off, ifd.end])
    for (const e of ifd.all) if (e.valueStart !== e.at + 8) ranges.push([e.valueStart, e.valueEnd])
  }
  if (p.thumb !== undefined) ranges.push([p.thumb.start, p.thumb.end])
  ranges.sort((x, y) => x[0] - y[0])
  const b = p.t.b
  let at = 0
  for (const [s, e] of ranges) {
    for (let i = at; i < s; i++) if (b[i] !== 0) return false
    at = Math.max(at, e)
  }
  for (let i = at; i < b.length; i++) if (b[i] !== 0) return false
  return true
}

const checkTiff = (b: Uint8Array, depth: number): Verdict => {
  const p = parseTiff(b, depth, false)
  if (p === undefined) return "bad"
  if (p.verdict !== "clean") return p.verdict
  return noHiddenBytes(p) ? "clean" : "metadata"
}

/** A TIFF block rebuilt from the kept entries: same byte order, IFD0 at 8, entries sorted, values word-aligned. */
const rebuildTiff = (p: TiffKeep): Uint8Array => {
  const { t } = p
  const even = (n: number): number => n + (n & 1)
  const valueSize = (e: Entry): number => (TYPE_SIZE[e.type] ?? 0) * e.count
  const exifEntries = p.exif?.entries ?? []
  const interop = p.interop?.entries.filter((e) => e.tag !== 0xa005) ?? []
  const exif = exifEntries.filter((e) => e.tag !== 0xa005)
  const hasExif = exif.length > 0 || interop.length > 0
  const thumb = p.thumb?.bytes
  // Pointer entries are rewritten (one LONG); `undefined` value = written later.
  type Out = { readonly tag: number; readonly type: number; readonly count: number; readonly src?: Entry }
  const plain = (list: ReadonlyArray<Entry>, drop: ReadonlySet<number>): Out[] =>
    list.filter((e) => !drop.has(e.tag)).map((e) => ({ tag: e.tag, type: e.type, count: e.count, src: e }))
  const ptr = (tag: number): Out => ({ tag, type: 4, count: 1 })
  const sorted = (list: Out[]): Out[] => list.sort((x, y) => x.tag - y.tag)
  const ifds: Array<{ entries: Out[]; off: number }> = []
  const ifd0 = sorted([...plain(p.ifd0.entries, tags([0x8769])), ...(hasExif ? [ptr(0x8769)] : [])])
  ifds.push({ entries: ifd0, off: 0 })
  if (hasExif) ifds.push({ entries: sorted([...plain(exif, tags([])), ...(interop.length > 0 ? [ptr(0xa005)] : [])]), off: 0 })
  if (interop.length > 0) ifds.push({ entries: sorted(plain(interop, tags([]))), off: 0 })
  const withThumb = thumb !== undefined && p.ifd1 !== undefined
  if (withThumb) ifds.push({ entries: sorted([...plain(p.ifd1?.entries ?? [], tags([0x0201, 0x0202])), ptr(0x0201), ptr(0x0202)]), off: 0 })
  // Layout.
  let size = 8
  for (const ifd of ifds) {
    ifd.off = size
    size += 2 + 12 * ifd.entries.length + 4
    for (const e of ifd.entries) if (e.src !== undefined && valueSize(e.src) > 4) size += even(valueSize(e.src))
  }
  const thumbAt = size
  if (withThumb) size += thumb.length
  const out = new Uint8Array(size)
  const view = new DataView(out.buffer)
  const w16 = (at: number, v: number): void => view.setUint16(at, v, t.le)
  const w32 = (at: number, v: number): void => view.setUint32(at, v, t.le)
  out.set(t.b.subarray(0, 4))
  w32(4, 8)
  const offsetOf = (tag: number): number => {
    if (tag === 0x8769) return ifds[1]?.off ?? 0
    if (tag === 0xa005) return ifds[2]?.off ?? 0
    if (tag === 0x0201) return thumbAt
    return thumb?.length ?? 0
  }
  for (let k = 0; k < ifds.length; k++) {
    const ifd = ifds[k]
    if (ifd === undefined) continue
    w16(ifd.off, ifd.entries.length)
    let values = ifd.off + 2 + 12 * ifd.entries.length + 4
    ifd.entries.forEach((e, j) => {
      const at = ifd.off + 2 + 12 * j
      w16(at, e.tag)
      w16(at + 2, e.type)
      w32(at + 4, e.count)
      if (e.src === undefined) w32(at + 8, offsetOf(e.tag))
      else {
        const n = valueSize(e.src)
        const v = t.b.subarray(e.src.valueStart, e.src.valueStart + n)
        if (n <= 4) out.set(v, at + 8)
        else {
          w32(at + 8, values)
          out.set(v, values)
          values += even(n)
        }
      }
    })
    // IFD0's next is IFD1 (the last IFD) when there is a thumbnail.
    const next = k === 0 && withThumb ? (ifds[ifds.length - 1]?.off ?? 0) : 0
    w32(ifd.off + 2 + 12 * ifd.entries.length, next)
  }
  if (withThumb) out.set(thumb, thumbAt)
  return out
}

const cleanTiff = (b: Uint8Array, depth: number): Uint8Array | undefined => {
  if (checkTiff(b, depth) === "clean") return b
  const p = parseTiff(b, depth, true)
  // Nothing left worth a block: the caller drops it.
  if (p === undefined || (p.ifd0.entries.length === 0 && (p.exif?.entries.length ?? 0) === 0 && p.thumb === undefined)) return undefined
  return rebuildTiff(p)
}

// =============================================================================
// JPEG thumbnails
// =============================================================================

/**
 * Walk a JPEG's segments to EOI (entropy-coded data skipped):
 * `each(marker, segStart, payloadStart, end)`. The offset after EOI, or -1
 * when malformed.
 */
const walkJpeg = (b: Uint8Array, each: (marker: number, segStart: number, payloadStart: number, end: number) => void): number => {
  if (!startsWith(b, [0xff, 0xd8])) return -1
  let i = 2
  let inScan = false
  while (i < b.length) {
    if (byteAt(b, i) !== 0xff) {
      if (!inScan) return -1
      i++
      continue
    }
    const segStart = i
    while (i < b.length && byteAt(b, i) === 0xff) i++
    if (i >= b.length) return -1
    const marker = byteAt(b, i)
    i++
    if (inScan && marker === 0x00) continue
    if ((marker >= 0xd0 && marker <= 0xd7) || marker === 0x01) continue
    if (marker === 0xd9) return i
    if (marker === 0xd8 || i + 2 > b.length) return -1
    const len = be16(b, i)
    const end = i + len
    if (len < 2 || end > b.length) return -1
    each(marker, segStart, i + 2, end)
    i = end
    inScan = marker === 0xda
  }
  return -1
}

/** An embedded JPEG thumbnail under `keep`: the image's segment allow-list, nested blocks checked, nothing after EOI. */
export const thumbKeep = (b: Uint8Array, depth: number): Verdict => {
  if (depth > MAX_DEPTH) return "metadata"
  let verdict: Verdict = "clean"
  const eoi = walkJpeg(b, (marker, _seg, start, end) => {
    if (verdict === "bad") return
    const payload = b.subarray(start, end)
    const seg = keepSegment(marker, payload)
    if (seg.kind === "block") verdict = worse(verdict, check(seg.block, payload.subarray(seg.at), depth + 1))
    else if (seg.kind === "comment") verdict = worse(verdict, commentHasLocation(payload) ? "location" : "clean")
    else if (seg.kind === "thumb") verdict = worse(verdict, thumbKeep(payload.subarray(seg.at), depth + 1))
    else if (seg.kind !== "plain") verdict = worse(verdict, "metadata")
  })
  if (eoi < 0) return "bad"
  return eoi === b.length ? verdict : worse(verdict, "metadata")
}

/** A thumbnail with every segment but the plain ones (and anything after EOI) removed; undefined when it cannot be walked. */
const thumbClean = (b: Uint8Array, depth: number): Uint8Array | undefined => {
  const keep: Array<readonly [number, number]> = []
  let at = 0
  const eoi = walkJpeg(b, (marker, segStart, start, end) => {
    if (keepSegment(marker, b.subarray(start, end)).kind === "plain") return
    keep.push([at, segStart])
    at = end
  })
  if (eoi < 0) return undefined
  keep.push([at, eoi])
  const out = new Uint8Array(keep.reduce((n, [s, e]) => n + e - s, 0))
  let o = 0
  for (const [s, e] of keep) {
    out.set(b.subarray(s, e), o)
    o += e - s
  }
  return thumbKeep(out, depth) === "clean" ? out : undefined
}

// =============================================================================
// IPTC-IIM
// =============================================================================

/** Datasets kept (record:dataset): envelope version and character set; application record version, title, urgency, categories, keywords, instructions, dates and times, by-line, headline, credit, source, copyright, caption, writer. */
const IPTC_ALLOW = new Set([
  "1:0", "1:90", "2:0", "2:5", "2:10", "2:15", "2:20", "2:25", "2:40", "2:55", "2:60", "2:62", "2:63", "2:80", "2:85", "2:105",
  "2:110", "2:115", "2:116", "2:120", "2:122",
])
/** Binary datasets: not text checked. */
const IPTC_BINARY = new Set(["1:0", "1:90", "2:0"])

interface Dataset {
  readonly start: number
  readonly end: number
  readonly key: string
  readonly value: Uint8Array
}

const datasets = (b: Uint8Array): Dataset[] | undefined => {
  const out: Dataset[] = []
  let i = 0
  while (i < b.length) {
    if (b[i] === 0x00) {
      for (let k = i; k < b.length; k++) if (b[k] !== 0) return undefined
      return out
    }
    if (b[i] !== 0x1c || i + 5 > b.length) return undefined
    let len = be16(b, i + 3)
    let header = 5
    if ((len & 0x8000) !== 0) {
      const n = len & 0x7fff
      if (n === 0 || n > 4 || i + 5 + n > b.length) return undefined
      len = 0
      for (let k = 0; k < n; k++) len = len * 256 + byteAt(b, i + 5 + k)
      header = 5 + n
    }
    const end = i + header + len
    if (end > b.length) return undefined
    out.push({ start: i, end, key: `${byteAt(b, i + 1)}:${byteAt(b, i + 2)}`, value: b.subarray(i + header, end) })
    i = end
  }
  return out
}

/** Record-2 place datasets: content location, city, sub-location, province/state, country code and name. */
const IPTC_PLACES = new Set(["2:26", "2:27", "2:90", "2:92", "2:95", "2:100", "2:101"])

const datasetVerdict = (d: Dataset): Verdict => {
  if (!IPTC_ALLOW.has(d.key)) return IPTC_PLACES.has(d.key) ? "location" : "metadata"
  return !IPTC_BINARY.has(d.key) && bytesHaveLocation(d.value) ? "location" : "clean"
}

const checkIptc = (b: Uint8Array): Verdict => {
  const list = datasets(b)
  if (list === undefined) return "bad"
  return list.reduce<Verdict>((v, d) => worse(v, datasetVerdict(d)), "clean")
}

const cleanIptc = (b: Uint8Array): Uint8Array | undefined => {
  const list = datasets(b)
  if (list === undefined) return undefined
  if (list.every((d) => datasetVerdict(d) === "clean")) return b
  return join(list.filter((d) => datasetVerdict(d) === "clean").map((d) => b.subarray(d.start, d.end)))
}

const join = (parts: ReadonlyArray<Uint8Array>): Uint8Array => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let at = 0
  for (const p of parts) {
    out.set(p, at)
    at += p.length
  }
  return out
}

// =============================================================================
// Photoshop image resources
// =============================================================================

/** Resources kept: resolution, print flags, halftoning, transfer, IPTC (cleaned), JPEG quality, grid, copyright flag, global angle, IDs base, version info, IPTC digest, print scale, pixel aspect ratio, print flags info. */
const PS_ALLOW = new Set([0x03ed, 0x03f3, 0x03f5, 0x03f8, 0x0404, 0x0406, 0x0408, 0x040a, 0x040d, 0x0414, 0x0421, 0x0425, 0x0426, 0x0428, 0x2710])

interface Resource {
  readonly start: number
  readonly end: number
  readonly id: number
  readonly sig: string
  readonly name: Uint8Array
  readonly data: Uint8Array
}

const resources = (b: Uint8Array): Resource[] | undefined => {
  const out: Resource[] = []
  let i = 0
  while (i < b.length) {
    const sig = ascii(b, i, i + 4)
    if (!/^[\x20-\x7e]{4}$/.test(sig)) {
      for (let k = i; k < b.length; k++) if (b[k] !== 0) return undefined
      return out
    }
    if (i + 7 > b.length) return undefined
    const nameLen = byteAt(b, i + 6)
    const sizeAt = i + 6 + ((nameLen + 2) & ~1)
    if (sizeAt + 4 > b.length) return undefined
    const size = be32(b, sizeAt)
    const start = sizeAt + 4
    if (start + size > b.length) return undefined
    const end = Math.min(start + size + (size & 1), b.length)
    out.push({ start: i, end, id: be16(b, i + 4), sig, name: b.subarray(i + 7, i + 7 + nameLen), data: b.subarray(start, start + size) })
    i = end
  }
  return out
}

const resourceVerdict = (r: Resource): Verdict => {
  if (r.sig !== "8BIM" || !PS_ALLOW.has(r.id)) return "metadata"
  if (r.name.length > 0 && bytesHaveLocation(r.name)) return "location"
  if (r.id === 0x0404) return checkIptc(r.data)
  if (r.id === 0x0421 && bytesHaveLocation(r.data)) return "location"
  return "clean"
}

const checkPhotoshop = (b: Uint8Array): Verdict => {
  const list = resources(b)
  if (list === undefined) return "bad"
  return list.reduce<Verdict>((v, r) => worse(v, resourceVerdict(r)), "clean")
}

const cleanPhotoshop = (b: Uint8Array): Uint8Array | undefined => {
  const list = resources(b)
  if (list === undefined) return undefined
  if (list.every((r) => resourceVerdict(r) === "clean")) return b
  const parts: Uint8Array[] = []
  let iptcChanged = false
  const kept: Array<Resource | readonly [Resource, Uint8Array]> = []
  for (const r of list) {
    if (r.id === 0x0404 && r.sig === "8BIM") {
      const iptc = cleanIptc(r.data)
      if (iptc !== r.data) iptcChanged = true
      if (iptc !== undefined && iptc.length > 0) kept.push([r, iptc])
      continue
    }
    if (resourceVerdict(r) === "clean") kept.push(r)
  }
  for (const k of kept) {
    if (!Array.isArray(k)) {
      const r = k as Resource
      if (r.id === 0x0425 && iptcChanged) continue
      parts.push(b.subarray(r.start, r.end))
      continue
    }
    const [r, data] = k as readonly [Resource, Uint8Array]
    const head = b.subarray(r.start, r.start + 6 + ((r.name.length + 2) & ~1))
    const size = new Uint8Array(4)
    new DataView(size.buffer).setUint32(0, data.length)
    parts.push(head, size, data, new Uint8Array(data.length & 1))
  }
  return join(parts)
}

// =============================================================================
// Dispatch
// =============================================================================

const tiffPart = (kind: Kind, b: Uint8Array): number => (kind === "exif" ? exifTiffStart(b) : 0)

const check = (kind: Kind, b: Uint8Array, depth: number): Verdict => {
  if (b.length === 0) return "clean"
  if (depth > MAX_DEPTH) return "metadata"
  switch (kind) {
    case "xmp":
      return xmpHasLocation(b, depth) ? "location" : "clean"
    case "tiff":
    case "exif":
      return checkTiff(b.subarray(tiffPart(kind, b)), depth)
    case "iptc":
      return checkIptc(b)
    case "photoshop":
      return checkPhotoshop(b)
    case "thumb":
      return thumbKeep(b, depth)
  }
}

const clean = (kind: BlockKind, b: Uint8Array, depth: number): Uint8Array | undefined => {
  if (b.length === 0) return b
  switch (kind) {
    case "xmp": {
      // A packet that had to be blanked whole goes with its container (an all-space packet is invalid XMP).
      const out = blankXmpLocation(b, depth)
      return xmpBlank(out) ? undefined : out
    }
    case "tiff":
    case "exif": {
      const at = tiffPart(kind, b)
      const sub = at === 0 ? b : b.subarray(at)
      const tiff = cleanTiff(sub, depth)
      if (tiff === undefined) return undefined
      return tiff === sub ? b : join([b.subarray(0, at), tiff])
    }
    case "iptc":
      return cleanIptc(b)
    case "photoshop":
      return cleanPhotoshop(b)
  }
}

/**
 * Whether a block carries location (or anything outside its allow-list,
 * which is refused with `metadataForbidden`, as is a malformed block).
 */
export const blockHasLocation = (kind: BlockKind, data: Uint8Array): boolean => {
  const v = check(kind, data, 0)
  if (v === "clean") return false
  if (v === "location") return true
  throw metadataForbidden()
}

/** Whether an embedded JPEG thumbnail (a JFXX APP0's) carries location: true, false, or undefined when it holds metadata outside the allow-list or is malformed. */
export const thumbHasLocation = (data: Uint8Array): boolean | undefined => {
  const v = thumbKeep(data, 0)
  return v === "clean" ? false : v === "location" ? true : undefined
}

/**
 * The block with everything outside its allow-list removed (EXIF, IPTC and
 * Photoshop rebuilt, so the length may change; XMP blanked in place), or
 * undefined when it is malformed or still not clean afterwards (the caller
 * then drops the whole container). A clean block comes back as is.
 */
export const blankBlock = (kind: BlockKind, data: Uint8Array): Uint8Array | undefined => {
  const out = clean(kind, data, 0)
  if (out === undefined) return undefined
  if (out === data) return out
  return check(kind, out, 0) === "clean" ? out : undefined
}

// =============================================================================
// Orientation (every mode; unchanged reading so `strip` results do not move)
// =============================================================================

/** IFD0's orientation, walking as the pre-allow-list reader did (any failure: undefined). */
const orientationOf = (b: Uint8Array): number | undefined => {
  const t = tiffHeader(b)
  if (t === undefined) return undefined
  let orientation = 1
  const seen = new Set<number>()
  const queue: number[] = []
  const enqueue = (off: number): boolean => {
    queue.push(off)
    return seen.size + queue.length <= MAX_IFDS
  }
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
      if (e.tag === 0x8825) {
        if (readIfd(t, u32(t, e.at + 8)) === undefined) return undefined
      } else if (e.tag === 0x8769 || e.tag === 0xa005) {
        if (!enqueue(u32(t, e.at + 8))) return undefined
      } else if (e.tag === 0x014a && (e.type === 4 || e.type === 13)) {
        if (seen.size + queue.length + e.count > MAX_IFDS) return undefined
        for (let k = 0; k < e.count; k++) queue.push(u32(t, e.valueStart + 4 * k))
      } else if (off === first && e.tag === 0x0112 && e.type === 3 && e.count === 1) {
        const v = u16(t, e.at + 8)
        orientation = v >= 1 && v <= 8 ? v : 1
      } else if (e.tag === 0x0201 && e.count === 1) {
        thumbAt = u32(t, e.at + 8)
      } else if (e.tag === 0x0202 && e.count === 1) {
        thumbLen = u32(t, e.at + 8)
      }
    }
    if (thumbAt !== undefined && thumbLen !== undefined && thumbLen > 0 && thumbAt + thumbLen > b.length) return undefined
    if (ifd.next !== 0 && !enqueue(ifd.next)) return undefined
  }
  return orientation
}

/**
 * The EXIF orientation (tag 0x0112 in IFD0) of an `exif` block: 1..8, 1 when
 * absent or malformed. Read as before the stage-4 review (exact `Exif\0`
 * prefix, lenient pointers) so `strip` results do not change.
 */
export const exifOrientation = (data: Uint8Array): number => orientationOf(data.subarray(ascii(data, 0, 5) === "Exif\0" ? 6 : 0)) ?? 1
