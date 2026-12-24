/**
 * GIF metadata: XMP in an application extension (shared with
 * ../validate/gif.ts) and the sanitizer.
 *
 * XMP is the application extension `XMP DataXMP`. Writers store the packet
 * raw, followed by a 258-byte "magic trailer" (0x01, 0xff..0x00, 0x00) that
 * makes any sub-block walk through the raw text land on the final 0x00. Under
 * `keep` only that raw form is accepted, and its packet is checked once.
 *
 * - `strip` drops comment, plain-text and unknown extensions, and every
 *   application extension but a canonical NETSCAPE2.0/ANIMEXTS1.0 loop block.
 * - `keep` keeps an allow-list: the NETSCAPE2.0/ANIMEXTS1.0 loop extension,
 *   the XMP extension with location blanked (when blanking would change the
 *   sub-block walk or leaves location, the extension goes), and comment and
 *   plain-text extensions whose text names no place or position
 *   (`gifTextHasLocation`). Every other application extension (C2PA_GIF, an
 *   XMP one under another name, ...) goes.
 * - `keep-gps` changes nothing but what every mode refuses.
 *
 * All modes drop unknown extension labels (refused in every mode) and bytes
 * after the trailer.
 */
import { invalidImage } from "../errors.js"
import type { MetadataMode } from "../metadata.js"
import { ascii, byteAt } from "../validate/bytes.js"
import { concat, removeRanges, type SanitizedImage } from "./jpeg.js"
import { blankXmpLocation, TEXT_CAP, textHasLocation, xmpBlank, xmpHasLocation } from "./xmp.js"

export const GIF_XMP_APP = "XMP DataXMP"

/** Application extensions `keep` keeps (the XMP one cleaned). */
export const GIF_KEEP_APPS = new Set(["NETSCAPE2.0", "ANIMEXTS1.0", GIF_XMP_APP])

/** End (exclusive) of the sub-block chain starting at `at`; throws invalidImage when truncated. */
export const skipSubBlocks = (bytes: Uint8Array, at: number): number => {
  let i = at
  for (;;) {
    if (i >= bytes.length) throw invalidImage()
    const len = byteAt(bytes, i)
    i++
    if (len === 0) return i
    i += len
    if (i > bytes.length) throw invalidImage()
  }
}

const deblock = (bytes: Uint8Array, at: number, end: number): Uint8Array => {
  const parts: Uint8Array[] = []
  let i = at
  while (i < end) {
    const len = byteAt(bytes, i)
    if (len === 0) break
    parts.push(bytes.subarray(i + 1, i + 1 + len))
    i += 1 + len
  }
  return concat(parts)
}

/** Whether a comment or plain-text extension's sub-blocks `[at, end)` name a place or position. */
export const gifTextHasLocation = (bytes: Uint8Array, at: number, end: number): boolean => {
  // Longer than TEXT_CAP is location without building the text.
  if (end - at > TEXT_CAP + TEXT_CAP / 255 + 2) return true
  const text = deblock(bytes, at, end)
  let s = ""
  for (let i = 0; i < text.length; i += 8192) s += String.fromCharCode(...text.subarray(i, i + 8192))
  return textHasLocation(s)
}

const MAGIC_TRAILER = [0x01, ...Array.from({ length: 256 }, (_, k) => 0xff - k), 0x00]

/** Whether `[at, end)` ends with the 258-byte magic trailer (the raw-packet form). */
const hasMagicTrailer = (bytes: Uint8Array, at: number, end: number): boolean =>
  end - at >= MAGIC_TRAILER.length && MAGIC_TRAILER.every((v, k) => bytes[end - MAGIC_TRAILER.length + k] === v)

/**
 * Whether the XMP sub-block chain in `[at, end)` (end after the terminator)
 * carries location (or anything outside the XMP allow-list): the raw packet
 * before the magic trailer. A chain without the trailer is not the standard
 * raw form and counts as location (one scan of the packet, no second pass
 * over the deblocked data).
 */
export const gifXmpHasLocation = (bytes: Uint8Array, at: number, end: number): boolean => {
  const packet = gifXmpPacket(bytes, at, end)
  return packet === undefined || xmpHasLocation(packet)
}

/** The raw XMP packet of the chain `[at, end)` (before the magic trailer), or undefined without the trailer. */
export const gifXmpPacket = (bytes: Uint8Array, at: number, end: number): Uint8Array | undefined =>
  hasMagicTrailer(bytes, at, end) ? bytes.subarray(at, end - MAGIC_TRAILER.length) : undefined

/**
 * The bytes of a clean XMP chain `[at, end)`, or undefined when it cannot be
 * blanked safely. Only the raw-packet form is blanked (spaces keep the
 * sub-block walk landing in the trailer); anything else with location goes.
 */
const cleanGifXmp = (bytes: Uint8Array, at: number, end: number): Uint8Array | undefined => {
  if (!gifXmpHasLocation(bytes, at, end)) return bytes.subarray(at, end)
  if (!hasMagicTrailer(bytes, at, end)) return undefined
  const raw = bytes.slice(at, end)
  const blanked = blankXmpLocation(raw.subarray(0, raw.length - MAGIC_TRAILER.length))
  if (xmpBlank(blanked)) return undefined
  raw.set(blanked)
  let walked: number
  try {
    walked = skipSubBlocks(raw, 0)
  } catch {
    return undefined
  }
  if (walked !== raw.length || gifXmpHasLocation(raw, 0, raw.length)) return undefined
  return raw
}

export const sanitizeGif = (bytes: Uint8Array, mode: MetadataMode): SanitizedImage => {
  const sig = ascii(bytes, 0, 6)
  if ((sig !== "GIF87a" && sig !== "GIF89a") || bytes.length < 13) throw invalidImage()
  const drops: Array<readonly [number, number]> = []
  const edits: Array<readonly [number, Uint8Array]> = []
  const packed = byteAt(bytes, 10)
  let i = 13
  if ((packed & 0x80) !== 0) {
    i += 3 << ((packed & 0x07) + 1)
    if (i > bytes.length) throw invalidImage()
  }
  for (;;) {
    if (i >= bytes.length) throw invalidImage()
    const block = byteAt(bytes, i)
    if (block === 0x2c) {
      if (i + 10 > bytes.length) throw invalidImage()
      const imagePacked = byteAt(bytes, i + 9)
      i += 10
      if ((imagePacked & 0x80) !== 0) i += 3 << ((imagePacked & 0x07) + 1)
      i += 1
      if (i > bytes.length) throw invalidImage()
      i = skipSubBlocks(bytes, i)
    } else if (block === 0x21) {
      const start = i
      const label = byteAt(bytes, i + 1)
      const body = i + 2
      if (label === 0xf9) {
        if (byteAt(bytes, body) !== 4 || body + 6 > bytes.length || byteAt(bytes, body + 5) !== 0) throw invalidImage()
        i = body + 6
        continue
      }
      const end = skipSubBlocks(bytes, body)
      i = end
      if (label === 0xff && byteAt(bytes, body) === 11) {
        const app = ascii(bytes, body + 1, body + 12)
        if (mode === "strip") {
          const loop =
            (app === "NETSCAPE2.0" || app === "ANIMEXTS1.0") &&
            end === body + 17 &&
            byteAt(bytes, body + 12) === 3 &&
            byteAt(bytes, body + 13) === 1
          if (!loop) drops.push([start, end])
        } else if (mode === "keep" && app === GIF_XMP_APP) {
          const clean = cleanGifXmp(bytes, body + 12, end)
          if (clean === undefined) drops.push([start, end])
          else edits.push([body + 12, clean])
        } else if (mode === "keep" && !GIF_KEEP_APPS.has(app)) {
          drops.push([start, end])
        }
      } else if ((label === 0xfe || label === 0x01) && mode !== "strip") {
        if (mode === "keep" && gifTextHasLocation(bytes, body, end)) drops.push([start, end])
      } else {
        drops.push([start, end])
      }
    } else if (block === 0x3b) {
      i++
      break
    } else {
      throw invalidImage()
    }
  }
  if (drops.length === 0 && i === bytes.length && edits.every(([at, d]) => d.every((v, k) => v === bytes[at + k]))) {
    return { bytes, orientation: 1 }
  }
  const edited = bytes.slice(0, i)
  for (const [at, data] of edits) edited.set(data, at)
  return { bytes: removeRanges(edited, drops), orientation: 1 }
}
