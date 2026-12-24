/**
 * The video path: the constrained H.264/AAC MP4 box allowlist.
 */
import { disallowed, invalidVideo, locationForbidden, MediaError, metadataForbidden, tooLarge } from "../errors.js"
import type { MetadataMode } from "../metadata.js"
import { xmpHasLocation } from "../sanitize/xmp.js"
import { ascii, be16, be32, byteAt } from "./bytes.js"
import { BUZZ_LIMITS } from "./file.js"
import { ftypBrands } from "./sniff.js"

/** Facts extracted from a validated MP4. */
export interface VideoMeta {
  readonly durationSecs: number
  readonly width: number
  readonly height: number
  readonly hasAudio: boolean
}

const MAX_BOXES = 100_000
const MAX_BOX_DEPTH = 32
const MAX_TOP_LEVEL_ATOMS = 1024

const FORBIDDEN_BOXES = new Set(["meta", "ilst", "keys", "data", "uuid", "xml ", "bxml", "loci", "©xyz", "name", "chap"])
const CONTAINER_BOXES = new Set(["moov", "trak", "mdia", "minf", "stbl", "edts", "dinf", "sinf", "schi"])
const ALLOWED_BOXES = new Set([
  "ftyp", "moov", "mdat", "free", "skip", "wide", "trak", "mdia", "minf", "stbl", "edts", "dinf",
  "sinf", "schi", "udta", "mvhd", "tkhd", "mdhd", "hdlr", "vmhd", "smhd", "dref", "url ", "urn ",
  "stsd", "stts", "stss", "ctts", "stsc", "stsz", "stco", "co64", "sgpd", "sbgp", "sdtp", "elst",
])

/** The 53-byte empty `udta` ffmpeg writes: the only `udta` body allowed. */
const EMPTY_FFMPEG_UDTA = Uint8Array.from([
  0, 0, 0, 0x35, 0x6d, 0x65, 0x74, 0x61, 0, 0, 0, 0, 0, 0, 0, 0x21, 0x68, 0x64, 0x6c, 0x72, 0, 0, 0, 0, 0, 0,
  0, 0, 0x6d, 0x64, 0x69, 0x72, 0x61, 0x70, 0x70, 0x6c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0x69, 0x6c,
  0x73, 0x74,
])

/** A box in the file. Exported for the sanitizer (../sanitize/mp4.ts). */
export interface Box {
  readonly kind: string
  /** Absolute offset of the box header. */
  readonly offset: number
  /** Absolute offset of the box payload and its exclusive end. */
  readonly start: number
  readonly end: number
}

/**
 * Read the child boxes in `[start, end)`; a malformed box is an invalid video.
 * With `terminator`, a final 32-bit zero (the QuickTime `udta` terminator) ends the list.
 */
const readBoxes = (bytes: Uint8Array, start: number, end: number, terminator = false): Box[] => {
  const boxes: Box[] = []
  let off = start
  while (off < end) {
    if (terminator && end - off === 4 && be32(bytes, off) === 0) break
    if (end - off < 8) throw invalidVideo()
    const compact = be32(bytes, off)
    const kind = ascii(bytes, off + 4, off + 8)
    let size: number
    let header: number
    if (compact === 1) {
      if (end - off < 16) throw invalidVideo()
      size = be32(bytes, off + 8) * 2 ** 32 + be32(bytes, off + 12)
      header = 16
    } else if (compact === 0) {
      size = end - off
      header = 8
    } else {
      size = compact
      header = 8
    }
    if (size < header || off + size > end) throw invalidVideo()
    boxes.push({ kind, offset: off, start: off + header, end: off + size })
    off += size
  }
  return boxes
}

/**
 * Something the metadata scan found. `metadata`: refused in every mode the
 * box is out of policy for (the sanitizer frees it). `location`: refused
 * under `keep` only; `xmp` names the packet the sanitizer may blank instead
 * of freeing the box.
 */
export interface Finding {
  readonly box: Box
  readonly problem: "metadata" | "location"
  readonly xmp?: { readonly start: number; readonly end: number }
}

export type Report = (finding: Finding) => void

interface Scan {
  readonly bytes: Uint8Array
  readonly mode: MetadataMode
  readonly report: Report
  n: number
}

const tick = (scan: Scan): void => {
  scan.n++
  if (scan.n > MAX_BOXES) throw invalidVideo()
}

/** `strip`: reject any box outside the constrained H.264/AAC allowlist (private boxes can carry GPS). */
const scanStrip = (scan: Scan, start: number, end: number, depth: number): void => {
  const { bytes } = scan
  if (depth > MAX_BOX_DEPTH) throw invalidVideo()
  for (const box of readBoxes(bytes, start, end)) {
    tick(scan)
    if (FORBIDDEN_BOXES.has(box.kind) || !ALLOWED_BOXES.has(box.kind)) {
      scan.report({ box, problem: "metadata" })
    } else if (box.kind === "udta") {
      const body = bytes.subarray(box.start, box.end)
      if (body.length !== EMPTY_FFMPEG_UDTA.length || !body.every((v, i) => v === EMPTY_FFMPEG_UDTA[i])) {
        scan.report({ box, problem: "metadata" })
      }
    } else if (CONTAINER_BOXES.has(box.kind)) {
      scanStrip(scan, box.start, box.end, depth + 1)
    }
  }
}

/** The XMP UUID, BE7ACFCB-97A9-42E8-9C71-999491E3AFAC. */
const XMP_UUID = Uint8Array.from([0xbe, 0x7a, 0xcf, 0xcb, 0x97, 0xa9, 0x42, 0xe8, 0x9c, 0x71, 0x99, 0x94, 0x91, 0xe3, 0xaf, 0xac])
const APPLE_LOCATION_KEY = "com.apple.quicktime.location."
/**
 * A `keys` name that is location by its words, whatever its domain (ffmpeg
 * writes a bare `location`; apps write their own reverse-DNS names).
 */
const LOCATION_KEY = /location|iso6709|gps|latitude|longitude|coordinates|geotag/i

/**
 * An ISO 6709 coordinate, the text form every phone and ffmpeg write
 * (`+40.2338-111.6585/`): latitude sign + 2 digits, longitude sign + 3. A
 * text value of this shape is location whatever atom or key holds it.
 */
const ISO6709 = /[+-]\d{2}(?:\d{2}){0,2}(?:\.\d+)?[+-]\d{3}(?:\d{2}){0,2}(?:\.\d+)?/

/** Whether `[start, end)` read as Latin-1 holds an ISO 6709 coordinate. */
const holdsCoordinate = (bytes: Uint8Array, start: number, end: number): boolean =>
  end > start && ISO6709.test(ascii(bytes, start, Math.min(end, start + 4096)))

/** Atoms that are location wherever they sit: QuickTime/Android `©xyz` and 3GPP `loci`. */
const LOCATION_ATOMS = new Set(["\u00a9xyz", "loci"])

/**
 * Children `udta` and `meta` may hold under `keep` ("refuse when unsure").
 * Every one is either a leaf value (text atoms, `hdlr`, `free`), a location
 * atom (refused), or a container scanned wherever it sits (`meta`, `ilst`
 * via `meta`, `uuid`, `XMP_`, `xml `). Anything else is refused (the
 * sanitizer frees it). `keep-gps` accepts any child.
 */
const SHARED_CHILDREN = ["free", "skip", "XMP_", "uuid", "xml ", "meta", "\u00a9xyz", "loci"]
const UDTA_CHILDREN = new Set([
  ...["nam", "ART", "alb", "day", "too", "cmt", "des", "gen", "wrt", "enc", "swr", "inf", "mak", "mod"].map((k) => `\u00a9${k}`),
  "cprt", "titl", "auth", "dscp", "perf", "gnre", "yrrc", "albm", "kywd", "rtng", "clsf",
  ...SHARED_CHILDREN,
])
/** `ilst` and `keys` only inside a `meta`, where `keys` names the `ilst` items. */
const META_CHILDREN = new Set(["hdlr", "keys", "ilst", ...SHARED_CHILDREN])

/** Under `keep`, report a child outside `allowed`; true when reported. */
const unknownChild = (scan: Scan, box: Box, allowed: ReadonlySet<string>): boolean => {
  if (scan.mode !== "keep" || allowed.has(box.kind)) return false
  scan.report({ box, problem: "metadata" })
  return true
}

const location = (scan: Scan, box: Box, xmp?: Finding["xmp"]): void => {
  if (scan.mode === "keep") scan.report(xmp === undefined ? { box, problem: "location" } : { box, problem: "location", xmp })
}

const isFourCC = (bytes: Uint8Array, at: number): boolean => {
  for (let i = at; i < at + 4; i++) {
    const c = byteAt(bytes, i)
    if ((c < 0x20 || c > 0x7e) && c !== 0xa9) return false
  }
  return true
}

/** An XMP packet in `[payloadStart, box.end)`: location under `keep`. */
const scanXmp = (scan: Scan, box: Box, payloadStart: number): void => {
  const start = Math.min(payloadStart, box.end)
  if (scan.mode === "keep" && xmpHasLocation(scan.bytes.subarray(start, box.end))) location(scan, box, { start, end: box.end })
}

/** A `uuid` box: XMP is checked; any other payload is unknown and may hold vendor GPS. */
const scanUuid = (scan: Scan, box: Box): void => {
  const { bytes } = scan
  const isXmp = box.end - box.start >= 16 && XMP_UUID.every((v, i) => bytes[box.start + i] === v)
  if (isXmp) scanXmp(scan, box, box.start + 16)
  else location(scan, box)
}

/**
 * `keys` (QuickTime metadata): 1-based index to key name. `foreign` is set
 * when an entry's namespace is not `mdta` (refused under `keep`).
 */
const parseKeys = (bytes: Uint8Array, box: Box, scan: Scan): { keys: Map<number, string>; foreign: boolean } => {
  const keys = new Map<number, string>()
  let foreign = false
  if (box.end - box.start < 8) throw invalidVideo()
  const count = be32(bytes, box.start + 4)
  let off = box.start + 8
  for (let i = 1; i <= count; i++) {
    tick(scan)
    if (box.end - off < 8) throw invalidVideo()
    const size = be32(bytes, off)
    if (size < 8 || off + size > box.end) throw invalidVideo()
    if (ascii(bytes, off + 4, off + 8) !== "mdta") foreign = true
    keys.set(i, ascii(bytes, off + 8, off + size))
    off += size
  }
  return { keys, foreign }
}

/** `ilst`: items are 4CCs (iTunes) or be32 key indexes (QuickTime `mdta`). */
const scanIlst = (scan: Scan, ilst: Box, keys: Map<number, string>, depth: number): void => {
  const { bytes } = scan
  if (depth > MAX_BOX_DEPTH) throw invalidVideo()
  for (const item of readBoxes(bytes, ilst.start, ilst.end)) {
    tick(scan)
    const key = keys.get(be32(bytes, item.offset + 4))
    if (LOCATION_ATOMS.has(item.kind) || key?.startsWith(APPLE_LOCATION_KEY) || (key !== undefined && LOCATION_KEY.test(key))) {
      location(scan, item)
    } else if (item.kind !== "free" && item.kind !== "skip") {
      // A value that is a coordinate is location under any key (`data`: type and locale, then the value).
      const values = readBoxes(bytes, item.start, item.end)
      for (const _ of values) tick(scan)
      if (values.some((v) => holdsCoordinate(bytes, v.start, v.end))) location(scan, item)
    }
  }
}

/** `meta`: an ISO full box (version/flags first) or the QuickTime variant without them. */
const scanMeta = (scan: Scan, meta: Box, depth: number): void => {
  const { bytes } = scan
  if (depth > MAX_BOX_DEPTH) throw invalidVideo()
  const len = meta.end - meta.start
  let start: number
  if (len === 0) return
  else if (len >= 8 && be32(bytes, meta.start) >= 8 && be32(bytes, meta.start) <= len && isFourCC(bytes, meta.start + 4)) start = meta.start
  else if (len >= 4) start = meta.start + 4
  else throw invalidVideo()
  const children = readBoxes(bytes, start, meta.end)
  const keysBox = children.find((b) => b.kind === "keys")
  const parsed = keysBox === undefined ? { keys: new Map<number, string>(), foreign: false } : parseKeys(bytes, keysBox, scan)
  const keys = parsed.keys
  // A key outside `mdta` names values we cannot judge: the whole `meta` goes, so no location item survives unnamed.
  if (scan.mode === "keep" && parsed.foreign) {
    scan.report({ box: meta, problem: "metadata" })
    return
  }
  for (const box of children) {
    tick(scan)
    if (unknownChild(scan, box, META_CHILDREN)) continue
    if (LOCATION_ATOMS.has(box.kind)) location(scan, box)
    else if (box.kind === "ilst") scanIlst(scan, box, keys, depth + 1)
    else if (box.kind === "meta") scanMeta(scan, box, depth + 1)
    else if (box.kind === "uuid") scanUuid(scan, box)
    else if (box.kind === "XMP_") scanXmp(scan, box, box.start)
    else if (box.kind === "xml ") scanXmp(scan, box, box.start + 4)
  }
}

/** `udta`: under `keep` only UDTA_CHILDREN, under `keep-gps` any child; location atoms, `meta`, `uuid` and XMP are looked into. */
const scanUdta = (scan: Scan, udta: Box, depth: number): void => {
  if (depth > MAX_BOX_DEPTH) throw invalidVideo()
  for (const box of readBoxes(scan.bytes, udta.start, udta.end, true)) {
    tick(scan)
    if (unknownChild(scan, box, UDTA_CHILDREN)) continue
    if (LOCATION_ATOMS.has(box.kind)) location(scan, box)
    else if (box.kind === "meta") scanMeta(scan, box, depth + 1)
    else if (box.kind === "uuid") scanUuid(scan, box)
    else if (box.kind === "XMP_" || box.kind === "xml ") scanXmp(scan, box, box.start)
    else if (box.kind !== "free" && box.kind !== "skip" && holdsCoordinate(scan.bytes, box.start, box.end)) location(scan, box)
  }
}

/** `keep` / `keep-gps`: the structural allowlist plus `udta`, `meta`, `uuid` and `XMP_` anywhere it walks. */
const scanKeep = (scan: Scan, start: number, end: number, depth: number): void => {
  if (depth > MAX_BOX_DEPTH) throw invalidVideo()
  for (const box of readBoxes(scan.bytes, start, end)) {
    tick(scan)
    if (box.kind === "udta") scanUdta(scan, box, depth + 1)
    else if (box.kind === "meta") scanMeta(scan, box, depth + 1)
    else if (box.kind === "uuid") scanUuid(scan, box)
    else if (box.kind === "XMP_") scanXmp(scan, box, box.start)
    else if (FORBIDDEN_BOXES.has(box.kind) || !ALLOWED_BOXES.has(box.kind)) scan.report({ box, problem: "metadata" })
    else if (CONTAINER_BOXES.has(box.kind)) scanKeep(scan, box.start, box.end, depth + 1)
  }
}

/**
 * Walk every box the metadata policy of `mode` looks at and `report` each
 * one it does not allow. Malformed boxes throw an invalid video. The
 * validator's `report` throws; the sanitizer's collects.
 */
export const scanMetadata = (bytes: Uint8Array, mode: MetadataMode, report: Report): void => {
  const scan: Scan = { bytes, mode, report, n: 0 }
  if (mode === "strip") scanStrip(scan, 0, bytes.length, 0)
  else scanKeep(scan, 0, bytes.length, 0)
}

const refuse: Report = (finding) => {
  throw finding.problem === "location" ? locationForbidden() : metadataForbidden()
}

/** `moov` must precede `mdat` so the file streams (fast-start). */
const checkMoovBeforeMdat = (bytes: Uint8Array): void => {
  let off = 0
  let moovSeen = false
  let atoms = 0
  while (off < bytes.length) {
    atoms++
    if (atoms > MAX_TOP_LEVEL_ATOMS) throw new MediaError(422, "moov atom must precede mdat")
    if (bytes.length - off < 8) return
    const compact = be32(bytes, off)
    const kind = ascii(bytes, off + 4, off + 8)
    let size: number
    if (compact === 1) {
      if (bytes.length - off < 16) return
      size = be32(bytes, off + 8) * 2 ** 32 + be32(bytes, off + 12)
      if (size < 16) return
    } else if (compact === 0) {
      if (kind === "mdat" && !moovSeen) throw new MediaError(422, "moov atom must precede mdat")
      return
    } else if (compact < 8) {
      return
    } else {
      size = compact
    }
    if (kind === "moov") moovSeen = true
    else if (kind === "mdat" && !moovSeen) throw new MediaError(422, "moov atom must precede mdat")
    off += size
  }
}

const child = (bytes: Uint8Array, parent: Box, kind: string): Box | undefined =>
  readBoxes(bytes, parent.start, parent.end).find((b) => b.kind === kind)

/**
 * Validate a buffered MP4: H.264 video (exactly one track), at most one AAC
 * audio track, 600 s and 2160x3840 ceilings, fast-start layout, and the
 * metadata `mode` allows (../metadata.ts): `strip` none; `keep` the `udta`,
 * `meta`, `uuid` and XMP boxes without location, `udta` / `meta` children
 * from a known allowlist and `keys` in the `mdta` namespace only (`©xyz`, `loci`, Apple
 * `com.apple.quicktime.location.*` items, XMP GPS, unknown `uuid` payloads);
 * `keep-gps` those with location too. Tracks other than one video and one
 * audio (GPMF, timed metadata) are refused in every mode: they can carry a
 * continuous GPS track.
 */
export const validateMp4 = (bytes: Uint8Array, maxBytes: number, mode: MetadataMode = "strip"): VideoMeta => {
  checkMoovBeforeMdat(bytes)
  if (bytes.length > Math.min(maxBytes, BUZZ_LIMITS.video)) throw tooLarge()
  scanMetadata(bytes, mode, refuse)

  const brands = ftypBrands(bytes)
  if (brands?.major === "qt  ") throw new MediaError(415, "unsupported container")

  const moov = readBoxes(bytes, 0, bytes.length).find((b) => b.kind === "moov")
  if (moov === undefined) throw invalidVideo()

  let video: { durationSecs: number; width: number; height: number } | undefined
  let hasAudio = false
  for (const trak of readBoxes(bytes, moov.start, moov.end).filter((b) => b.kind === "trak")) {
    const mdia = child(bytes, trak, "mdia")
    const tkhd = child(bytes, trak, "tkhd")
    const mdhd = mdia && child(bytes, mdia, "mdhd")
    const hdlr = mdia && child(bytes, mdia, "hdlr")
    const minf = mdia && child(bytes, mdia, "minf")
    const stbl = minf && child(bytes, minf, "stbl")
    const stsd = stbl && child(bytes, stbl, "stsd")
    if (!tkhd || !mdhd || !hdlr || !stsd) throw invalidVideo()

    const handler = ascii(bytes, hdlr.start + 8, hdlr.start + 12)
    const codec = ascii(bytes, stsd.start + 12, stsd.start + 16)
    if (handler === "vide") {
      if (video !== undefined) throw metadataForbidden()
      if (codec !== "avc1") throw new MediaError(415, "wrong codec")
      const v1 = byteAt(bytes, mdhd.start) === 1
      const timescale = be32(bytes, mdhd.start + (v1 ? 20 : 12))
      const duration = v1
        ? be32(bytes, mdhd.start + 24) * 2 ** 32 + be32(bytes, mdhd.start + 28)
        : be32(bytes, mdhd.start + 16)
      if (timescale === 0) throw invalidVideo()
      const durationSecs = Math.floor((duration * 1000) / timescale) / 1000
      if (durationSecs <= 0) throw invalidVideo()
      if (durationSecs > 600) throw new MediaError(422, "duration too long")
      const wOff = tkhd.start + (byteAt(bytes, tkhd.start) === 1 ? 88 : 76)
      const width = be16(bytes, wOff)
      const height = be16(bytes, wOff + 4)
      if (Math.min(width, height) > 2160 || Math.max(width, height) > 3840) {
        throw new MediaError(422, "resolution too high")
      }
      video = { durationSecs, width, height }
    } else if (handler === "soun") {
      if (hasAudio) throw metadataForbidden()
      if (codec !== "mp4a") throw new MediaError(415, "wrong codec")
      hasAudio = true
    } else {
      throw metadataForbidden()
    }
  }
  if (video === undefined) {
    throw hasAudio ? disallowed("audio/mp4") : invalidVideo()
  }
  return { ...video, hasAudio }
}
