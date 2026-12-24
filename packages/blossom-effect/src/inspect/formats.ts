/**
 * Format walkers for `inspect` (stage 4e): find each metadata block in a
 * JPEG, PNG, WebP, GIF or MP4 / QuickTime file and hand it to ./blocks.ts.
 * Every walker is bounds-checked and stops (with an `Unreadable ...` item) at
 * the first structure it cannot follow; none throws.
 */
import { ascii, be16, be32, byteAt, startsWith } from "../validate/bytes.js"
import { type Box, KEEP_HANDLERS, LOCATION_KEY, readBoxes, scanMetadata, trackHandler } from "../validate/mp4.js"
import { blockHasLocation, type BlockKind, commentHasLocation, keepSegment, thumbHasLocation } from "../sanitize/exif.js"
import { assembleExt, extChunk, extValid, type ExtChunk } from "../sanitize/jpeg.js"
import { hexBlock, pngKeepChunk, pngText } from "../sanitize/png.js"
import { GIF_KEEP_APPS, GIF_XMP_APP, gifTextHasLocation, gifXmpPacket, skipSubBlocks } from "../sanitize/gif.js"
import { webpKeepChunk } from "../sanitize/webp.js"
import { makeReader, type ReadBlock } from "./blocks.js"
import { add, checked, type Ctx, isoCoordinate, type MetadataCategory, text } from "./items.js"

/** Read a metadata block, then check it as the relay's `keep` check does. */
const readChecked = (ctx: Ctx, kind: BlockKind, data: Uint8Array, source: string, depth: number): void => {
  // XMP is checked by its reader; a nested block by its top-level block's check (one check per block, never repeated per level).
  if (kind === "xmp" || depth > 0) read(ctx, kind, data, source, depth)
  else checked(ctx, source, () => read(ctx, kind, data, source, depth), () => blockHasLocation(kind, data))
}

/** A carrier `keep` refuses and drops unread: it may hold location. */
const unchecked = (ctx: Ctx, source: string, what: string): void =>
  add(ctx, "location", source, "Metadata that may hold location (not checked)", what)

// =============================================================================
// JPEG
// =============================================================================

const jpegSegments = (ctx: Ctx, b: Uint8Array, source: string, depth: number): void => {
  const prefix = source === "" ? "" : `${source} `
  if (!startsWith(b, [0xff, 0xd8])) {
    add(ctx, "other", source || "JPEG", "Unreadable JPEG")
    return
  }
  const ext: ExtChunk[] = []
  const icc: Uint8Array[] = []
  let i = 2
  let inScan = false
  while (i < b.length) {
    if (byteAt(b, i) !== 0xff) {
      if (inScan) {
        i++
        continue
      }
      add(ctx, "other", `${prefix}JPEG`, "Unreadable JPEG structure")
      return
    }
    while (i < b.length && byteAt(b, i) === 0xff) i++
    const marker = byteAt(b, i)
    i++
    if (inScan && marker === 0x00) continue
    if ((marker >= 0xd0 && marker <= 0xd7) || marker === 0x01) continue
    if (marker === 0xd9) {
      const rest = b.subarray(i)
      if (depth === 0 && rest.some((v) => v !== 0)) {
        const video = ascii(rest, 4, 8) === "ftyp" || ascii(rest, 0, 4096).includes("ftyp")
        add(ctx, "other", "JPEG", video ? "Video after the image (Motion Photo)" : "Data after the image", `${rest.length} bytes`)
      }
      break
    }
    if (i + 2 > b.length) break
    const len = be16(b, i)
    const end = i + len
    if (len < 2 || end > b.length) {
      add(ctx, "other", `${prefix}JPEG`, "Unreadable JPEG structure")
      return
    }
    const p = b.subarray(i + 2, end)
    const seg = keepSegment(marker, p)
    if (marker === 0xda) inScan = true
    else if (seg.kind === "block") {
      const label = seg.block === "exif" ? "EXIF" : seg.block === "xmp" ? "XMP" : "Photoshop"
      readChecked(ctx, seg.block, p.subarray(seg.at), `${prefix}${label}`, depth)
    } else if (seg.kind === "ext") {
      const chunk = extChunk(b, i + 2, end)
      if (chunk !== undefined) ext.push(chunk)
      else unchecked(ctx, `${prefix}Extended XMP`, "malformed chunk")
    } else if (marker === 0xe2 && ascii(p, 0, 12) === "ICC_PROFILE\0") icc.push(p.subarray(14))
    else if (marker === 0xe2 && ascii(p, 0, 4) === "MPF\0") add(ctx, "other", `${prefix}JPEG`, "Extra pictures (MPF: depth or HDR maps)")
    else if (seg.kind === "comment") add(ctx, commentHasLocation(p) ? "location" : "description", `${prefix}JPEG`, "Comment", text(p))
    else if (seg.kind === "thumb") {
      add(ctx, "thumbnail", `${prefix}JFIF`, "Thumbnail", `${p.length} bytes`)
      const has = thumbHasLocation(p.subarray(seg.at))
      if (has !== false) add(ctx, "location", `${prefix}JFIF`, has ? "Location in the thumbnail" : "Metadata that may hold location (not checked)")
    } else if (marker === 0xe0 && ascii(p, 0, 5) === "JFXX\0") add(ctx, "thumbnail", `${prefix}JFIF`, "Thumbnail", `${p.length} bytes`)
    else if (seg.kind === "unknown") unchecked(ctx, `${prefix}JPEG`, seg.what)
    i = end
  }
  if (icc.length > 0) {
    const all = new Uint8Array(icc.reduce((n, c) => n + c.length, 0))
    let at = 0
    for (const c of icc) {
      all.set(c, at)
      at += c.length
    }
    read(ctx, "icc", all, `${prefix}JPEG`, depth)
  }
  if (ext.length > 0) {
    if (!extValid(ext)) unchecked(ctx, `${prefix}Extended XMP`, "packets that cannot be reassembled")
    else for (const packet of assembleExt(b, ext).values()) readChecked(ctx, "xmp", packet, `${prefix}Extended XMP`, depth)
  }
}

const read: ReadBlock = makeReader(jpegSegments)

// =============================================================================
// PNG, WebP, GIF
// =============================================================================

const PNG_TEXT: Record<string, readonly [MetadataCategory, string]> = {
  title: ["description", "Title"],
  author: ["author", "Author"],
  description: ["description", "Description"],
  copyright: ["author", "Copyright"],
  "creation time": ["date", "Date created"],
  software: ["software", "Software"],
  comment: ["description", "Comment"],
  source: ["camera", "Source device"],
}

const png = (ctx: Ctx, b: Uint8Array): void => {
  let i = 8
  while (i + 12 <= b.length) {
    const len = be32(b, i)
    const kind = ascii(b, i + 4, i + 8)
    const start = i + 8
    const end = start + len
    if (end + 4 > b.length) {
      add(ctx, "other", "PNG", "Unreadable PNG structure")
      return
    }
    const data = b.subarray(start, end)
    const keep = pngKeepChunk(kind, data)
    if (keep.kind === "block") readChecked(ctx, keep.block, data, "EXIF", 0)
    else if (keep.kind === "drop") {
      if (kind === "iCCP" || kind === "sPLT") add(ctx, "location", "PNG", kind === "iCCP" ? "Colour profile" : "Palette", text(data))
      else unchecked(ctx, "PNG", kind)
    } else if (kind === "iCCP") add(ctx, "colour-profile", "PNG", "Colour profile", text(data))
    else if (kind === "tIME" && len === 7) {
      const two = (k: number): string => String(byteAt(data, k)).padStart(2, "0")
      add(ctx, "date", "PNG", "Date modified", `${be16(data, 0)}-${two(2)}-${two(3)} ${two(4)}:${two(5)}:${two(6)}`)
    } else if (keep.kind === "text") {
      const carrier = pngText(kind, data)
      const nul = data.indexOf(0)
      const key = nul > 0 ? ascii(data, 0, nul) : ""
      if (carrier.kind === "plain") readChecked(ctx, carrier.block, data.subarray(carrier.start, carrier.end), "PNG XMP", 0)
      else if (carrier.kind === "hex") readChecked(ctx, carrier.block, hexBlock(data, carrier), `PNG ${key}`, 0)
      else if (carrier.kind === "opaque") add(ctx, "location", "PNG text", "Compressed metadata this reader cannot check", key)
      else {
        let value: string | undefined
        if (kind === "tEXt") value = text(data.subarray(nul + 1))
        else if (kind === "iTXt" && byteAt(data, nul + 1) === 0) {
          const lang = data.indexOf(0, nul + 3)
          const translated = lang < 0 ? -1 : data.indexOf(0, lang + 1)
          if (translated >= 0) value = text(data.subarray(translated + 1))
        } else value = "(compressed)"
        const known = PNG_TEXT[key.toLowerCase()]
        const category = carrier.kind === "location" ? "location" : (known?.[0] ?? "other")
        add(ctx, category, "PNG text", known?.[1] ?? key, value)
      }
    } else if (kind === "IEND") return
    i = end + 4
  }
}

const le32 = (b: Uint8Array, at: number): number =>
  (byteAt(b, at) | (byteAt(b, at + 1) << 8) | (byteAt(b, at + 2) << 16) | (byteAt(b, at + 3) << 24)) >>> 0

/** WebP chunks in `[from, to)`; an `ANMF` frame's chunks (after its 16-byte header) are walked too. */
const webpChunks = (ctx: Ctx, b: Uint8Array, from: number, to: number, frame: boolean): void => {
  let i = from
  while (i + 8 <= to) {
    const kind = ascii(b, i, i + 4)
    const len = le32(b, i + 4)
    const start = i + 8
    const end = start + len
    if (end > to) {
      add(ctx, "other", "WebP", "Unreadable WebP structure")
      return
    }
    const data = b.subarray(start, end)
    const keep = webpKeepChunk(kind, frame)
    if (kind === "EXIF") readChecked(ctx, "exif", data, frame ? "WebP frame EXIF" : "EXIF", 0)
    else if (kind === "XMP ") readChecked(ctx, "xmp", data, frame ? "WebP frame XMP" : "XMP", 0)
    else if (kind === "ICCP" && !frame) read(ctx, "icc", data, "WebP", 0)
    else if (kind === "ANMF" && !frame && len >= 16) webpChunks(ctx, b, start + 16, end, true)
    else if (keep === "drop") unchecked(ctx, frame ? "WebP frame" : "WebP", kind)
    i = end + (len & 1)
  }
}

const webp = (ctx: Ctx, b: Uint8Array): void => webpChunks(ctx, b, 12, b.length, false)

const gif = (ctx: Ctx, b: Uint8Array): void => {
  const packed = byteAt(b, 10)
  let i = 13
  if ((packed & 0x80) !== 0) i += 3 << ((packed & 0x07) + 1)
  while (i < b.length) {
    const block = byteAt(b, i)
    if (block === 0x3b) return
    if (block === 0x2c) {
      if (i + 10 > b.length) break
      const imagePacked = byteAt(b, i + 9)
      i += 10
      if ((imagePacked & 0x80) !== 0) i += 3 << ((imagePacked & 0x07) + 1)
      i = skipSubBlocks(b, i + 1)
    } else if (block === 0x21) {
      const label = byteAt(b, i + 1)
      const body = i + 2
      const end = skipSubBlocks(b, body)
      if (label === 0xfe) {
        let out = ""
        for (let k = body; k < end - 1 && out.length < 4096; ) {
          const n = byteAt(b, k)
          out += ascii(b, k + 1, k + 1 + n)
          k += 1 + n
        }
        add(ctx, gifTextHasLocation(b, body, end) ? "location" : "description", "GIF", "Comment", out)
      } else if (label === 0x01) {
        if (gifTextHasLocation(b, body, end)) add(ctx, "location", "GIF", "Plain text")
      } else if (label === 0xff && byteAt(b, body) === 11) {
        const app = ascii(b, body + 1, body + 12)
        const data = body + 12
        if (app === GIF_XMP_APP) {
          const packet = gifXmpPacket(b, data, end)
          if (packet === undefined) unchecked(ctx, "XMP", "XMP without the raw-packet trailer")
          else read(ctx, "xmp", packet, "XMP", 0)
        }
        else if (!GIF_KEEP_APPS.has(app)) unchecked(ctx, "GIF", app)
      }
      i = end
    } else {
      add(ctx, "other", "GIF", "Unreadable GIF structure")
      return
    }
  }
}

// =============================================================================
// MP4 / QuickTime
// =============================================================================

const QT_ATOMS: Record<string, readonly [MetadataCategory, string]> = {
  "©xyz": ["location", "GPS position"],
  "©day": ["date", "Date"],
  "©too": ["software", "Encoder"],
  "©swr": ["software", "Software"],
  "©mak": ["camera", "Camera make"],
  "©mod": ["camera", "Camera model"],
  "©nam": ["description", "Title"],
  "©ART": ["author", "Artist"],
  "©aut": ["author", "Author"],
  "©wrt": ["author", "Writer"],
  "©cmt": ["description", "Comment"],
  "©des": ["description", "Description"],
  "©inf": ["description", "Information"],
  "©enc": ["software", "Encoded by"],
  cprt: ["author", "Copyright"],
  titl: ["description", "Title"],
  auth: ["author", "Author"],
  dscp: ["description", "Description"],
  kywd: ["description", "Keywords"],
}

/** Apple's QuickTime keys (iPhone video), by their last part. */
const APPLE_KEYS: Record<string, readonly [MetadataCategory, string]> = {
  "location.iso6709": ["location", "GPS position"],
  "location.accuracy.horizontal": ["location", "GPS accuracy"],
  "location.name": ["location", "Place name"],
  make: ["camera", "Camera make"],
  model: ["camera", "Camera model"],
  software: ["software", "Software"],
  creationdate: ["date", "Date taken"],
  author: ["author", "Author"],
  description: ["description", "Description"],
  title: ["description", "Title"],
  comment: ["description", "Comment"],
}

/** A QuickTime `keys` name: Apple's own, else the words that name what it holds. */
const keyCategory = (key: string): readonly [MetadataCategory, string] => {
  const k = key.toLowerCase()
  const apple = k.startsWith("com.apple.quicktime.") ? APPLE_KEYS[k.slice("com.apple.quicktime.".length)] : undefined
  if (apple !== undefined) return apple
  if (LOCATION_KEY.test(k)) return ["location", key]
  if (/\b(make|model|camera|lens)\b|\.make$|\.model$/.test(k)) return ["camera", key]
  if (/software|encoder|version/.test(k)) return ["software", key]
  if (/date|time/.test(k)) return ["date", key]
  if (/author|artist|copyright|owner|creator/.test(k)) return ["author", key]
  if (/title|description|comment|keyword/.test(k)) return ["description", key]
  return ["other", key]
}

/** The text of an iTunes / QuickTime `data` atom (type, locale, value), if it is text. */
const dataText = (b: Uint8Array, item: Box): string | undefined => {
  for (const d of readBoxes(b, item.start, item.end)) {
    if (d.kind !== "data" || d.end - d.start < 8) continue
    const type = be32(b, d.start) & 0xffffff
    return type === 1 || type === 4 || type === 0 ? text(b.subarray(d.start + 8, d.end)) : `${d.end - d.start - 8} bytes`
  }
  return undefined
}

/**
 * An `hdlr` whose name (after full box, pre_defined, handler type and 12
 * reserved bytes) holds a coordinate: a location item, as the relay counts it.
 * A plain name (`VideoHandler`) is not listed.
 */
const mp4Hdlr = (ctx: Ctx, b: Uint8Array, hdlr: Box): void => {
  const name = hdlr.start + 24
  if (name >= hdlr.end) return
  const value = text(b.subarray(name, hdlr.end))
  if (isoCoordinate(value) !== undefined) add(ctx, "location", "MP4 hdlr", "Handler name", value)
}

const mp4Meta = (ctx: Ctx, b: Uint8Array, meta: Box, depth: number): void => {
  if (depth > 6) return
  const len = meta.end - meta.start
  if (len === 0) return
  const isoForm = !(len >= 8 && be32(b, meta.start) >= 8 && be32(b, meta.start) <= len && /^[\x20-\x7e\xa9]{4}$/.test(ascii(b, meta.start + 4, meta.start + 8)))
  const children = readBoxes(b, isoForm ? meta.start + 4 : meta.start, meta.end)
  const keys = new Map<number, string>()
  const keysBox = children.find((c) => c.kind === "keys")
  if (keysBox !== undefined && keysBox.end - keysBox.start >= 8) {
    let off = keysBox.start + 8
    const count = be32(b, keysBox.start + 4)
    for (let k = 1; k <= count && off + 8 <= keysBox.end; k++) {
      const size = be32(b, off)
      if (size < 8 || off + size > keysBox.end) break
      keys.set(k, ascii(b, off + 8, off + size))
      off += size
    }
  }
  for (const c of children) {
    if (c.kind === "ilst") {
      for (const item of readBoxes(b, c.start, c.end)) {
        if (item.kind === "free" || item.kind === "skip") continue
        const key = keys.get(be32(b, item.offset + 4))
        const value = dataText(b, item)
        if (key !== undefined) {
          const [category, label] = keyCategory(key)
          add(ctx, category, "MP4 keys", label, value)
        } else {
          const known = QT_ATOMS[item.kind]
          add(ctx, known?.[0] ?? "other", "MP4 ilst", known?.[1] ?? item.kind, value)
        }
      }
    } else if (c.kind === "meta") mp4Meta(ctx, b, c, depth + 1)
    else if (c.kind === "hdlr") mp4Hdlr(ctx, b, c)
    else if (c.kind === "XMP_" || c.kind === "xml ") read(ctx, "xmp", b.subarray(c.start + (c.kind === "xml " ? 4 : 0), c.end), "MP4 XMP", 0)
    else if (c.kind === "uuid") mp4Uuid(ctx, b, c)
  }
}

const XMP_UUID = [0xbe, 0x7a, 0xcf, 0xcb, 0x97, 0xa9, 0x42, 0xe8, 0x9c, 0x71, 0x99, 0x94, 0x91, 0xe3, 0xaf, 0xac]

const mp4Uuid = (ctx: Ctx, b: Uint8Array, box: Box): void => {
  if (box.end - box.start >= 16 && XMP_UUID.every((v, k) => b[box.start + k] === v)) read(ctx, "xmp", b.subarray(box.start + 16, box.end), "MP4 XMP", 0)
  else add(ctx, "other", "MP4", "Vendor data (uuid box)", `${box.end - box.start} bytes`)
}

/** A QuickTime text atom (16-bit length, 16-bit language, text) or an iTunes item with `data`. */
const atomText = (b: Uint8Array, box: Box): string | undefined => {
  const len = box.end - box.start
  if (len >= 4) {
    const n = be16(b, box.start)
    if (n > 0 && 4 + n <= len) return text(b.subarray(box.start + 4, box.start + 4 + n))
  }
  if (len >= 16 && ascii(b, box.start + 4, box.start + 8) === "data") return dataText(b, box)
  return len > 0 ? text(b.subarray(box.start, box.end)) : undefined
}

/** 3GPP `loci`: full box, language, name, role, then longitude, latitude, altitude as 16.16 fixed point. */
const loci = (b: Uint8Array, box: Box): string | undefined => {
  const nameEnd = b.indexOf(0, box.start + 6)
  const name = nameEnd < 0 || nameEnd >= box.end ? "" : text(b.subarray(box.start + 6, nameEnd))
  const at = nameEnd + 2
  if (nameEnd < 0 || at + 8 > box.end) return name || undefined
  const fixed = (o: number): number => (be32(b, o) | 0) / 65536
  const position = `${fixed(at + 4).toFixed(4)}, ${fixed(at).toFixed(4)}`
  return name === "" ? position : `${name} (${position})`
}

const mp4Udta = (ctx: Ctx, b: Uint8Array, udta: Box): void => {
  for (const c of readBoxes(b, udta.start, udta.end, true)) {
    if (c.kind === "free" || c.kind === "skip") continue
    if (c.kind === "meta") mp4Meta(ctx, b, c, 0)
    else if (c.kind === "loci") add(ctx, "location", "MP4 udta", "Place (3GPP)", loci(b, c))
    else if (c.kind === "XMP_" || c.kind === "xml ") read(ctx, "xmp", b.subarray(c.start, c.end), "MP4 XMP", 0)
    else if (c.kind === "uuid") mp4Uuid(ctx, b, c)
    else {
      const known = QT_ATOMS[c.kind]
      add(ctx, known?.[0] ?? "other", "MP4 udta", known?.[1] ?? c.kind, atomText(b, c))
    }
  }
}

const TIMED: Record<string, string> = { meta: "Timed metadata track", camm: "Camera motion track" }

const mp4 = (ctx: Ctx, b: Uint8Array): void => {
  const walk = (start: number, end: number, depth: number): void => {
    if (depth > 8) return
    for (const box of readBoxes(b, start, end)) {
      if (box.kind === "udta") mp4Udta(ctx, b, box)
      else if (box.kind === "meta") mp4Meta(ctx, b, box, 0)
      else if (box.kind === "uuid") mp4Uuid(ctx, b, box)
      else if (box.kind === "XMP_") read(ctx, "xmp", b.subarray(box.start, box.end), "MP4 XMP", 0)
      else if (box.kind === "trak") {
        const handler = trackHandler(b, box)
        if (handler !== undefined && !KEEP_HANDLERS.has(handler)) {
          const stsd = findStsd(b, box)
          const codec = stsd === undefined ? handler : ascii(b, stsd.start + 12, stsd.start + 16)
          add(ctx, "timed-metadata", "MP4 track", TIMED[handler] ?? `${handler} track`, codec)
        }
        walk(box.start, box.end, depth + 1)
      } else if (box.kind === "hdlr") mp4Hdlr(ctx, b, box)
      else if (box.kind === "moov" || box.kind === "mdia" || box.kind === "minf") walk(box.start, box.end, depth + 1)
    }
  }
  try {
    walk(0, b.length, 0)
  } catch {
    add(ctx, "other", "MP4", "Unreadable box structure")
  }
  // hasLocation follows the relay: whatever its `keep` check counts as
  // location (an unknown `uuid` box that may hold vendor GPS, ...) sets it,
  // even when the item above names it as something else.
  try {
    scanMetadata(b, "keep", (finding) => {
      if (finding.problem === "location") ctx.location = true
    })
  } catch {
    // A file the relay refuses as invalid is not location by that refusal.
  }
}

const findStsd = (b: Uint8Array, trak: Box): Box | undefined => {
  let box: Box | undefined = trak
  for (const kind of ["mdia", "minf", "stbl", "stsd"]) {
    if (box === undefined) return undefined
    const parent: Box = box
    box = readBoxes(b, parent.start, parent.end).find((c) => c.kind === kind)
  }
  return box
}

// =============================================================================
// Entry
// =============================================================================

/** Which walker reads `mime`. */
export const walkers: Record<string, (ctx: Ctx, b: Uint8Array) => void> = {
  "image/jpeg": (ctx, b) => jpegSegments(ctx, b, "", 0),
  "image/png": png,
  "image/webp": webp,
  "image/gif": gif,
  "image/tiff": (ctx, b) => read(ctx, "tiff", b, "TIFF", 0),
  "video/mp4": mp4,
}
