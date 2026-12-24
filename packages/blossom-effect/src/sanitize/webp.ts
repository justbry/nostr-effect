/**
 * WebP sanitizer.
 *
 * - `strip` keeps only the image chunks Buzz allows (`VP8 `, `VP8L`, `VP8X`,
 *   `ALPH`, `ANIM`, `ANMF`), clears the VP8X ICC, EXIF and XMP flags, keeps
 *   only `ALPH`/`VP8 `/`VP8L` inside each ANMF frame, and rewrites the lengths
 *   and the RIFF size.
 * - `keep` keeps an allow-list: the image chunks, `ICCP`, and `EXIF` and
 *   `XMP ` with location blanked in place (top level; inside an ANMF frame
 *   only `ALPH`, `VP8 `, `VP8L`, `EXIF` and `XMP `). A metadata chunk that is
 *   malformed or cannot be blanked is dropped, and so is every other chunk
 *   (`C2PA`, `XMP\0`, `_PMX`, `exif`, `LIST`, ...); the VP8X EXIF/XMP flag is
 *   cleared when no such chunk remains.
 * - `keep-gps` changes nothing.
 *
 * All modes drop bytes past the RIFF size.
 */
import { invalidImage } from "../errors.js"
import type { MetadataMode } from "../metadata.js"
import { ascii, le32 } from "../validate/bytes.js"
import { blankBlock, exifOrientation, type BlockKind } from "./exif.js"
import { concat, type SanitizedImage } from "./jpeg.js"

const TOP_IMAGE = new Set(["VP8 ", "VP8L", "VP8X", "ALPH", "ANIM", "ANMF"])
const FRAME_IMAGE = new Set(["ALPH", "VP8 ", "VP8L"])
/** What `keep` keeps as is; EXIF and XMP are cleaned. */
const TOP_KEEP = new Set([...TOP_IMAGE, "ICCP"])

interface Chunk {
  readonly kind: string
  readonly data: Uint8Array
}

const chunks = (bytes: Uint8Array, from: number): Chunk[] => {
  const out: Chunk[] = []
  let i = from
  while (i < bytes.length) {
    if (i + 8 > bytes.length) throw invalidImage()
    const len = le32(bytes, i + 4)
    const start = i + 8
    const next = start + len + (len & 1)
    if (next > bytes.length) throw invalidImage()
    out.push({ kind: ascii(bytes, i, i + 4), data: bytes.subarray(start, start + len) })
    i = next
  }
  return out
}

const encode = (c: Chunk): Uint8Array => {
  const out = new Uint8Array(8 + c.data.length + (c.data.length & 1))
  for (let k = 0; k < 4; k++) out[k] = c.kind.charCodeAt(k)
  new DataView(out.buffer).setUint32(4, c.data.length, true)
  out.set(c.data, 8)
  return out
}

const riff = (list: ReadonlyArray<Chunk>): Uint8Array => {
  const body = concat([Uint8Array.from([0x57, 0x45, 0x42, 0x50]), ...list.map(encode)])
  const out = new Uint8Array(8 + body.length)
  out.set([0x52, 0x49, 0x46, 0x46])
  new DataView(out.buffer).setUint32(4, body.length, true)
  out.set(body, 8)
  return out
}

/** The metadata block a chunk type holds, if any (shared with ../validate/webp.ts). */
export const webpMetaBlock = (kind: string): BlockKind | undefined => (kind === "EXIF" ? "exif" : kind === "XMP " ? "xmp" : undefined)

/**
 * What `keep` does with a chunk (shared with ../validate/webp.ts): `keep`
 * it, clean its `block`, or `drop` it. `frame`: inside an ANMF frame.
 */
export const webpKeepChunk = (kind: string, frame: boolean): "keep" | "drop" | BlockKind => {
  const block = webpMetaBlock(kind)
  if (block !== undefined) return block
  return (frame ? FRAME_IMAGE : TOP_KEEP).has(kind) ? "keep" : "drop"
}

/** A clean chunk under `keep`, or undefined to drop it. */
const cleanMeta = (c: Chunk, frame: boolean): Chunk | undefined => {
  const keep = webpKeepChunk(c.kind, frame)
  if (keep === "keep") return c
  if (keep === "drop") return undefined
  const clean = blankBlock(keep, c.data)
  return clean === undefined ? undefined : { kind: c.kind, data: clean }
}

const cleanFrame = (frame: Chunk, mode: MetadataMode): Chunk => {
  if (frame.data.length < 16) throw invalidImage()
  const inner = chunks(frame.data, 16)
  const kept = mode === "strip" ? inner.filter((c) => FRAME_IMAGE.has(c.kind)) : inner.flatMap((c) => cleanMeta(c, true) ?? [])
  return { kind: "ANMF", data: concat([frame.data.subarray(0, 16), ...kept.map(encode)]) }
}

export const sanitizeWebp = (bytes: Uint8Array, mode: MetadataMode): SanitizedImage => {
  if (bytes.length < 12 || ascii(bytes, 0, 4) !== "RIFF" || ascii(bytes, 8, 12) !== "WEBP") throw invalidImage()
  const size = le32(bytes, 4) + 8
  if (size > bytes.length || size < 12) throw invalidImage()
  const body = bytes.subarray(0, size)
  const list = chunks(body, 12)
  const exif = list.find((c) => c.kind === "EXIF")
  const orientation = exif === undefined ? 1 : exifOrientation(exif.data)
  if (mode === "keep-gps") return { bytes: size === bytes.length ? bytes : body.slice(), orientation }

  let out: Chunk[]
  if (mode === "strip") {
    out = list
      .filter((c) => TOP_IMAGE.has(c.kind))
      .map((c) => {
        if (c.kind === "VP8X" && c.data.length > 0) {
          const data = c.data.slice()
          data[0] = (data[0] ?? 0) & ~(0x20 | 0x08 | 0x04)
          return { kind: c.kind, data }
        }
        return c.kind === "ANMF" ? cleanFrame(c, mode) : c
      })
  } else {
    out = list.flatMap((c) => (c.kind === "ANMF" ? [cleanFrame(c, mode)] : (cleanMeta(c, false) ?? [])))
    // A dropped EXIF or XMP chunk takes its VP8X flag with it when no other remains.
    const gone = (block: BlockKind): boolean =>
      list.some((c) => webpMetaBlock(c.kind) === block) && !out.some((c) => webpMetaBlock(c.kind) === block)
    const clear = (gone("exif") ? 0x08 : 0) | (gone("xmp") ? 0x04 : 0)
    out = out.map((c) => {
      if (c.kind !== "VP8X" || c.data.length === 0 || clear === 0) return c
      const flags = (c.data[0] ?? 0) & ~clear
      if (flags === c.data[0]) return c
      const data = c.data.slice()
      data[0] = flags
      return { kind: c.kind, data }
    })
  }
  const rebuilt = riff(out)
  const same = rebuilt.length === bytes.length && rebuilt.every((v, k) => v === bytes[k])
  return { bytes: same ? bytes : rebuilt, orientation }
}
