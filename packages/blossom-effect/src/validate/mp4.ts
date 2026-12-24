/**
 * The video path: the constrained H.264/AAC MP4 box allowlist.
 */
import { disallowed, invalidVideo, MediaError, metadataForbidden, tooLarge } from "../errors.js"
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

interface Box {
  readonly kind: string
  /** Absolute offset of the box payload and its exclusive end. */
  readonly start: number
  readonly end: number
}

/** Read the child boxes in `[start, end)`; a malformed box is an invalid video. */
const readBoxes = (bytes: Uint8Array, start: number, end: number): Box[] => {
  const boxes: Box[] = []
  let off = start
  while (off < end) {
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
    boxes.push({ kind, start: off + header, end: off + size })
    off += size
  }
  return boxes
}

/** Reject any box outside the constrained H.264/AAC allowlist (private boxes can carry GPS). */
const checkMetadataFree = (bytes: Uint8Array, start: number, end: number, count: { n: number }, depth: number): void => {
  if (depth > MAX_BOX_DEPTH) throw invalidVideo()
  for (const box of readBoxes(bytes, start, end)) {
    count.n++
    if (count.n > MAX_BOXES) throw invalidVideo()
    if (FORBIDDEN_BOXES.has(box.kind) || !ALLOWED_BOXES.has(box.kind)) throw metadataForbidden()
    if (box.kind === "udta") {
      const body = bytes.subarray(box.start, box.end)
      if (body.length !== EMPTY_FFMPEG_UDTA.length || !body.every((v, i) => v === EMPTY_FFMPEG_UDTA[i])) {
        throw metadataForbidden()
      }
    } else if (CONTAINER_BOXES.has(box.kind)) {
      checkMetadataFree(bytes, box.start, box.end, count, depth + 1)
    }
  }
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
 * audio track, 600 s and 2160x3840 ceilings, fast-start layout, no metadata.
 */
export const validateMp4 = (bytes: Uint8Array, maxBytes: number): VideoMeta => {
  checkMoovBeforeMdat(bytes)
  if (bytes.length > Math.min(maxBytes, BUZZ_LIMITS.video)) throw tooLarge()
  checkMetadataFree(bytes, 0, bytes.length, { n: 0 }, 0)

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
