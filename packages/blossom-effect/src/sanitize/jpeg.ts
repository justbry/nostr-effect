/**
 * JPEG metadata: which segments carry what (shared with ../validate/jpeg.ts)
 * and the sanitizer.
 *
 * - `strip` drops every segment Buzz's validator refuses (APP1..APP13, APP15,
 *   COM, a non-canonical JFIF APP0 or Adobe APP14), the rule of
 *   buzz-school's `sanitizeJpeg`, walked like the validator so progressive
 *   scans and segments between scans are handled too.
 * - `keep` keeps the segments of an allow-list (`keepSegment` in ./exif.ts)
 *   and cleans each block to its own allow-list: EXIF and Photoshop/IPTC are
 *   rebuilt (a new segment length), standard XMP and every extended-XMP
 *   packet are blanked in place. A block that is malformed or cannot
 *   be blanked is dropped whole; so is every APPn segment outside the
 *   allow-list (MPF, FPXR, GoPro, Ducky, JUMBF/C2PA, an APP1 with another
 *   header, ...), a comment that names a place or position, and a JFXX
 *   thumbnail that is not clean.
 * - `keep-gps` changes nothing.
 *
 * All modes drop bytes after EOI (they can hide data; every mode refuses them).
 */
import { invalidImage } from "../errors.js"
import type { MetadataMode } from "../metadata.js"
import { ascii, be16, be32, byteAt, startsWith } from "../validate/bytes.js"
import { blankBlock, commentHasLocation, exifOrientation, keepSegment, thumbHasLocation, XMP_EXT_SIG } from "./exif.js"
import { blankXmpLocation, xmpBlank, xmpHasLocation } from "./xmp.js"

export { keepSegment, PHOTOSHOP_SIG, XMP_EXT_SIG, XMP_SIG } from "./exif.js"

/** One extended-XMP chunk: GUID, full packet length, this chunk's offset, and its data (absolute in the file). */
export interface ExtChunk {
  readonly guid: string
  readonly full: number
  readonly offset: number
  readonly start: number
  readonly end: number
}

const EXT_HEADER = XMP_EXT_SIG.length + 32 + 8

/** Parse an extended-XMP chunk whose payload starts at `base` in `file`; undefined when malformed. */
export const extChunk = (file: Uint8Array, base: number, end: number): ExtChunk | undefined => {
  if (end - base < EXT_HEADER) return undefined
  const at = base + XMP_EXT_SIG.length
  const full = be32(file, at + 32)
  const offset = be32(file, at + 36)
  const start = base + EXT_HEADER
  if (full > file.length || offset + (end - start) > full) return undefined
  return { guid: ascii(file, at, at + 32), full, offset, start, end }
}

/** Each GUID's reassembled packet (gaps are zeros). */
export const assembleExt = (file: Uint8Array, chunks: ReadonlyArray<ExtChunk>): Map<string, Uint8Array> => {
  const packets = new Map<string, Uint8Array>()
  for (const c of chunks) {
    let packet = packets.get(c.guid)
    if (packet === undefined) {
      packet = new Uint8Array(c.full)
      packets.set(c.guid, packet)
    }
    if (packet.length === c.full) packet.set(file.subarray(c.start, c.end), c.offset)
  }
  return packets
}

/** At most this many extended-XMP packets per file, and this many bytes across them. */
export const MAX_EXT_PACKETS = 4
export const MAX_EXT_BYTES = 1 << 20

/**
 * Whether a file's extended-XMP chunks can be reassembled: at most
 * MAX_EXT_PACKETS GUIDs and MAX_EXT_BYTES in all, one full length per GUID,
 * and no two chunks of a GUID overlapping. Checked before anything is allocated.
 */
export const extValid = (chunks: ReadonlyArray<ExtChunk>): boolean => {
  const byGuid = new Map<string, ExtChunk[]>()
  for (const c of chunks) {
    const list = byGuid.get(c.guid)
    if (list === undefined) {
      if (byGuid.size >= MAX_EXT_PACKETS) return false
      byGuid.set(c.guid, [c])
    } else {
      if ((list[0]?.full ?? c.full) !== c.full) return false
      list.push(c)
    }
  }
  let total = 0
  for (const list of byGuid.values()) {
    total += list[0]?.full ?? 0
    if (total > MAX_EXT_BYTES) return false
    const sorted = [...list].sort((x, y) => x.offset - y.offset)
    for (let k = 1; k < sorted.length; k++) {
      const prev = sorted[k - 1]
      const cur = sorted[k]
      if (prev !== undefined && cur !== undefined && prev.offset + (prev.end - prev.start) > cur.offset) return false
    }
  }
  return true
}

const isCanonicalJfif = (payload: Uint8Array): boolean =>
  payload.length >= 14 &&
  ascii(payload, 0, 5) === "JFIF\0" &&
  payload.length === 14 + 3 * byteAt(payload, 12) * byteAt(payload, 13)

/** The segments Buzz's validator refuses. */
const stripForbidden = (marker: number, payload: Uint8Array): boolean =>
  (marker === 0xe0 && !isCanonicalJfif(payload)) ||
  (marker === 0xee && (payload.length !== 12 || ascii(payload, 0, 5) !== "Adobe")) ||
  (marker >= 0xe1 && marker <= 0xed) ||
  marker === 0xef ||
  marker === 0xfe

export interface SanitizedImage {
  readonly bytes: Uint8Array
  /** EXIF orientation of the input (1..8); 1 when there is none. */
  readonly orientation: number
}

export const sanitizeJpeg = (bytes: Uint8Array, mode: MetadataMode): SanitizedImage => {
  if (!startsWith(bytes, [0xff, 0xd8])) throw invalidImage()
  const drops: Array<readonly [number, number]> = []
  const edits: Array<readonly [number, Uint8Array]> = []
  const inserts: Array<readonly [number, Uint8Array]> = []
  const ext: Array<ExtChunk & { readonly seg: readonly [number, number] }> = []
  let orientation = 0
  let i = 2
  let inScan = false
  let eoi = -1
  while (i < bytes.length) {
    if (byteAt(bytes, i) !== 0xff) {
      if (inScan) {
        i++
        continue
      }
      throw invalidImage()
    }
    const segStart = i
    while (i < bytes.length && byteAt(bytes, i) === 0xff) i++
    if (i >= bytes.length) throw invalidImage()
    const marker = byteAt(bytes, i)
    i++
    if (inScan && marker === 0x00) continue
    if ((marker >= 0xd0 && marker <= 0xd7) || marker === 0x01) continue
    if (marker === 0xd9) {
      eoi = i
      break
    }
    if (marker === 0xd8) throw invalidImage()
    if (i + 2 > bytes.length) throw invalidImage()
    const len = be16(bytes, i)
    if (len < 2) throw invalidImage()
    const end = i + len
    if (end > bytes.length) throw invalidImage()
    const payloadStart = i + 2
    const payload = bytes.subarray(payloadStart, end)
    if (orientation === 0 && marker === 0xe1 && ascii(payload, 0, 5) === "Exif\0") orientation = exifOrientation(payload)
    if (mode === "strip") {
      if (stripForbidden(marker, payload)) drops.push([segStart, end])
    } else if (mode === "keep") {
      const seg = keepSegment(marker, payload)
      if (seg.kind === "ext") {
        const chunk = extChunk(bytes, payloadStart, end)
        if (chunk === undefined) drops.push([segStart, end])
        else ext.push({ ...chunk, seg: [segStart, end] })
      } else if (seg.kind === "block") {
        const data = payload.subarray(seg.at)
        const clean = blankBlock(seg.block, data)
        const size = 2 + seg.at + (clean?.length ?? 0)
        if (clean === undefined || size > 0xffff) drops.push([segStart, end])
        else if (clean.length === data.length) {
          if (clean !== data) edits.push([payloadStart + seg.at, clean])
        } else {
          // A rebuilt EXIF or Photoshop block: a new segment of the new length.
          const out = new Uint8Array(2 + size)
          out.set([0xff, marker, size >> 8, size & 0xff])
          out.set(payload.subarray(0, seg.at), 4)
          out.set(clean, 4 + seg.at)
          drops.push([segStart, end])
          inserts.push([segStart, out])
        }
      } else if (seg.kind === "unknown") {
        drops.push([segStart, end])
      } else if (seg.kind === "comment" && commentHasLocation(payload)) {
        drops.push([segStart, end])
      } else if (seg.kind === "thumb" && thumbHasLocation(payload.subarray(seg.at)) !== false) {
        drops.push([segStart, end])
      }
    }
    i = end
    inScan = marker === 0xda
  }
  if (eoi < 0) throw invalidImage()

  if (ext.length > 0) {
    const bad = new Set<string>()
    if (!extValid(ext)) for (const c of ext) bad.add(c.guid)
    const packets = bad.size > 0 ? new Map<string, Uint8Array>() : assembleExt(bytes, ext)
    for (const [guid, packet] of packets) {
      if (bad.has(guid) || !xmpHasLocation(packet)) continue
      const clean = blankXmpLocation(packet)
      if (xmpBlank(clean) || xmpHasLocation(clean)) bad.add(guid)
      else for (const c of ext) if (c.guid === guid) edits.push([c.start, clean.subarray(c.offset, c.offset + c.end - c.start)])
    }
    for (const c of ext) if (bad.has(c.guid)) drops.push(c.seg)
  }

  if (drops.length === 0 && edits.length === 0 && eoi === bytes.length) return { bytes, orientation: orientation || 1 }
  const edited = bytes.slice(0, eoi)
  for (const [at, data] of edits) edited.set(data, at)
  return { bytes: removeRanges(edited, drops, inserts), orientation: orientation || 1 }
}

/** `bytes` without the given (non-overlapping) ranges, with `inserts` placed at the start of the range they replace. */
export const removeRanges = (
  bytes: Uint8Array,
  ranges: ReadonlyArray<readonly [number, number]>,
  inserts: ReadonlyArray<readonly [number, Uint8Array]> = []
): Uint8Array => {
  if (ranges.length === 0) return bytes
  const sorted = [...ranges].sort((a, b) => a[0] - b[0])
  const at0 = new Map(inserts)
  const parts: Uint8Array[] = []
  let at = 0
  for (const [start, end] of sorted) {
    if (start > at) parts.push(bytes.subarray(at, start))
    const insert = at0.get(start)
    if (insert !== undefined) parts.push(insert)
    at = Math.max(at, end)
  }
  parts.push(bytes.subarray(at))
  return concat(parts)
}

export const concat = (parts: ReadonlyArray<Uint8Array>): Uint8Array => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let at = 0
  for (const p of parts) {
    out.set(p, at)
    at += p.length
  }
  return out
}
