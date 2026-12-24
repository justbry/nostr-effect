/**
 * Readers for the metadata blocks images share (stage 4e): a TIFF structure
 * (EXIF, and a TIFF / DNG file itself), XMP packets, IPTC-IIM datasets,
 * Photoshop image resources and ICC colour profiles. Each reports items into
 * a Ctx and never throws: what it cannot read becomes an `Unreadable ...` item.
 *
 * The same bounds as the sanitizer: 16 IFDs per TIFF, nesting depth 4, and the
 * Ctx byte budget, so a block that points at itself cannot fan out.
 */
import { ascii, be16, be32, byteAt } from "../validate/bytes.js"
import { type Entry, MAX_IFDS, readIfd, type Tiff, tiffHeader, TYPE_SIZE, u16, u32 } from "../sanitize/exif.js"
import {
  cleanXmpName,
  finder,
  forEachXmpAttribute,
  isXmpLocationQName,
  type LocationPrefixes,
  xmpHasLocation,
  xmpLocationPrefixes,
  xmpUnreadable,
} from "../sanitize/xmp.js"
import { add, charge, type Ctx, full, MAX_DEPTH, type MetadataCategory, text } from "./items.js"

export type Block = "tiff" | "exif" | "xmp" | "iptc" | "photoshop" | "icc" | "jpeg"

/** Read the block `data` of `kind`; `source` names where it sits (`EXIF`, `Thumbnail EXIF`, ...). */
export type ReadBlock = (ctx: Ctx, kind: Block, data: Uint8Array, source: string, depth: number) => void

// =============================================================================
// TIFF / EXIF
// =============================================================================

const TIFF_TAGS: Record<number, readonly [MetadataCategory, string]> = {
  0x010e: ["description", "Description"],
  0x010f: ["camera", "Camera make"],
  0x0110: ["camera", "Camera model"],
  0x0112: ["orientation", "Orientation"],
  0x0131: ["software", "Software"],
  0x0132: ["date", "Date modified"],
  0x013b: ["author", "Artist"],
  0x8298: ["author", "Copyright"],
  0x9003: ["date", "Date taken"],
  0x9004: ["date", "Date digitized"],
  0x9010: ["date", "Time zone"],
  0x9011: ["date", "Time zone (taken)"],
  0x9286: ["description", "User comment"],
  0x927c: ["maker-note", "Maker note"],
  0xa420: ["other", "Image unique ID"],
  0xa430: ["author", "Camera owner"],
  0xa431: ["camera", "Camera serial number"],
  0xa433: ["camera", "Lens make"],
  0xa434: ["camera", "Lens model"],
  0xa435: ["camera", "Lens serial number"],
  0x9c9b: ["description", "Title (Windows)"],
  0x9c9c: ["description", "Comment (Windows)"],
  0x9c9d: ["author", "Author (Windows)"],
  0x9c9e: ["description", "Keywords (Windows)"],
  0x9c9f: ["description", "Subject (Windows)"],
}

const ORIENTATIONS = ["", "normal", "mirrored", "rotated 180°", "flipped", "mirrored, rotated 90°", "rotated 90°", "mirrored, rotated 270°", "rotated 270°"]

const rational = (t: Tiff, at: number): number => {
  const d = u32(t, at + 4)
  return d === 0 ? Number.NaN : u32(t, at) / d
}

/** Most bytes of one entry decoded for its preview (the preview is 120 characters). */
const MAX_VALUE_BYTES = 1024

/** An entry's value as text: ASCII, a number, a rational, UCS-2 (Windows XP tags) or a byte count. */
const entryValue = (t: Tiff, e: Entry): string | undefined => {
  const size = (TYPE_SIZE[e.type] ?? 0) * e.count
  if (size === 0) return undefined
  const raw = t.b.subarray(e.valueStart, e.valueStart + Math.min(size, MAX_VALUE_BYTES + 8))
  if (e.tag === 0x927c) return `${size} bytes`
  if (e.tag >= 0x9c9b && e.tag <= 0x9c9f) {
    let out = ""
    for (let k = 0; k + 1 < raw.length && out.length < 200; k += 2) out += String.fromCharCode(byteAt(raw, k) | (byteAt(raw, k + 1) << 8))
    return out.replace(/\u0000+$/, "")
  }
  if (e.tag === 0x9286) return text(raw.subarray(8, 8 + MAX_VALUE_BYTES))
  switch (e.type) {
    case 2:
    case 7:
      return text(raw.subarray(0, MAX_VALUE_BYTES))
    case 3:
      return String(u16(t, e.valueStart))
    case 4:
      return String(u32(t, e.valueStart))
    case 5: {
      const v = rational(t, e.valueStart)
      return Number.isFinite(v) ? String(Math.round(v * 1000) / 1000) : undefined
    }
    default:
      return undefined
  }
}

/** Degrees, minutes, seconds (three rationals) as signed decimal degrees. */
const dms = (t: Tiff, e: Entry | undefined, ref: string | undefined): number | undefined => {
  if (e === undefined || e.type !== 5 || e.count < 3) return undefined
  const [d, m, s] = [0, 1, 2].map((k) => rational(t, e.valueStart + 8 * k))
  if (d === undefined || m === undefined || s === undefined || ![d, m, s].every(Number.isFinite)) return undefined
  const v = d + m / 60 + s / 3600
  return ref === "S" || ref === "W" ? -v : v
}

const gps = (ctx: Ctx, t: Tiff, off: number, source: string): void => {
  const ifd = readIfd(t, off)
  if (ifd === undefined) {
    add(ctx, "location", `${source} GPS`, "Unreadable GPS data")
    return
  }
  if (ifd.entries.length === 0) return
  const by = new Map(ifd.entries.map((e) => [e.tag, e]))
  const ref = (tag: number): string | undefined => {
    const e = by.get(tag)
    return e === undefined ? undefined : ascii(t.b, e.valueStart, e.valueStart + 1)
  }
  const lat = dms(t, by.get(2), ref(1))
  const lon = dms(t, by.get(4), ref(3))
  const src = `${source} GPS`
  if (lat !== undefined && lon !== undefined) add(ctx, "location", src, "GPS position", `${lat.toFixed(5)}, ${lon.toFixed(5)}`)
  const alt = by.get(6)
  if (alt !== undefined && alt.type === 5) {
    const v = rational(t, alt.valueStart)
    if (Number.isFinite(v)) add(ctx, "location", src, "GPS altitude", `${Math.round((ref(5) === "\u0001" ? -v : v) * 10) / 10} m`)
  }
  const known = new Set([0, 1, 2, 3, 4, 5, 6])
  const rest = ifd.entries.filter((e) => !known.has(e.tag)).length
  if (rest > 0 || (lat === undefined && lon === undefined && alt === undefined)) add(ctx, "location", src, "Other GPS data", `${rest || ifd.entries.length} entries`)
}

const readTiff = (ctx: Ctx, b: Uint8Array, source: string, depth: number, read: ReadBlock): void => {
  const t = tiffHeader(b)
  if (t === undefined) {
    add(ctx, "other", source, "Unreadable EXIF")
    return
  }
  const seen = new Set<number>()
  // Each GPS IFD is read once, and at most MAX_IFDS of them: an IFD of 16k
  // GPS pointers (all to one place, or each to another) stays linear.
  const gpsSeen = new Set<number>()
  const first = u32(t, 4)
  const queue: Array<{ off: number; ifd1: boolean }> = first === 0 ? [] : [{ off: first, ifd1: false }]
  while (queue.length > 0) {
    const { off, ifd1 } = queue.shift() ?? { off: 0, ifd1: false }
    if (seen.has(off)) continue
    if (seen.size >= MAX_IFDS) {
      add(ctx, "other", source, "Unreadable EXIF", "too many IFDs")
      return
    }
    seen.add(off)
    const ifd = readIfd(t, off)
    if (ifd === undefined) {
      add(ctx, "other", source, "Unreadable EXIF")
      return
    }
    let thumbAt: number | undefined
    let thumbLen: number | undefined
    for (const e of ifd.entries) {
      if (e.tag === 0x8825) {
        const at = u32(t, e.at + 8)
        if (gpsSeen.has(at)) continue
        if (gpsSeen.size >= MAX_IFDS) {
          if (gpsSeen.size === MAX_IFDS) add(ctx, "location", `${source} GPS`, "Unreadable GPS data", "too many GPS blocks")
          gpsSeen.add(-1)
          continue
        }
        gpsSeen.add(at)
        gps(ctx, t, at, source)
      }
      else if (e.tag === 0x8769 || e.tag === 0xa005 || e.tag === 0x0190) {
        if (queue.length < MAX_IFDS) queue.push({ off: u32(t, e.at + 8), ifd1: false })
      } else if (e.tag === 0x014a && (e.type === 4 || e.type === 13)) {
        for (let k = 0; k < e.count && queue.length < MAX_IFDS; k++) queue.push({ off: u32(t, e.valueStart + 4 * k), ifd1: false })
      } else if (e.tag === 0x02bc || e.tag === 0x83bb || e.tag === 0x8649 || e.tag === 0x8773) {
        const size = (TYPE_SIZE[e.type] ?? 0) * e.count
        const kind: Block = e.tag === 0x02bc ? "xmp" : e.tag === 0x83bb ? "iptc" : e.tag === 0x8649 ? "photoshop" : "icc"
        if (size > 0) read(ctx, kind, b.subarray(e.valueStart, e.valueStart + size), source, depth + 1)
      } else if (e.tag === 0x0201 && e.count === 1) thumbAt = u32(t, e.at + 8)
      else if (e.tag === 0x0202 && e.count === 1) thumbLen = u32(t, e.at + 8)
      else if (!ifd1) {
        const known = TIFF_TAGS[e.tag]
        if (known === undefined) continue
        // Past MAX_ITEMS a plain tag is only counted, never decoded.
        if (full(ctx)) {
          ctx.dropped++
          continue
        }
        const value = entryValue(t, e)
        if (e.tag === 0x0112) {
          const v = Number(value)
          if (v >= 2 && v <= 8) add(ctx, "orientation", source, "Orientation", ORIENTATIONS[v])
        } else add(ctx, known[0], source, known[1], value)
      }
    }
    if (thumbAt !== undefined && thumbLen !== undefined && thumbLen > 0 && thumbAt + thumbLen <= b.length) {
      add(ctx, "thumbnail", source, "Thumbnail", `${thumbLen} bytes`)
      read(ctx, "jpeg", b.subarray(thumbAt, thumbAt + thumbLen), "Thumbnail", depth + 1)
    }
    if (ifd.next !== 0 && queue.length < MAX_IFDS) queue.push({ off: ifd.next, ifd1: off === first })
  }
}

// =============================================================================
// XMP
// =============================================================================

const XMP_NAMES: Record<string, readonly [MetadataCategory, string]> = {
  make: ["camera", "Camera make"],
  model: ["camera", "Camera model"],
  lens: ["camera", "Lens"],
  lensmodel: ["camera", "Lens model"],
  serialnumber: ["camera", "Camera serial number"],
  bodyserialnumber: ["camera", "Camera serial number"],
  creatortool: ["software", "Software"],
  software: ["software", "Software"],
  createdate: ["date", "Date created"],
  datecreated: ["date", "Date created"],
  datetimeoriginal: ["date", "Date taken"],
  datetimedigitized: ["date", "Date digitized"],
  modifydate: ["date", "Date modified"],
  metadatadate: ["date", "Metadata date"],
  creator: ["author", "Creator"],
  artist: ["author", "Artist"],
  rights: ["author", "Copyright"],
  copyright: ["author", "Copyright"],
  owner: ["author", "Owner"],
  cameraownername: ["author", "Camera owner"],
  credit: ["author", "Credit"],
  description: ["description", "Description"],
  title: ["description", "Title"],
  headline: ["description", "Headline"],
  subject: ["description", "Keywords"],
  keywords: ["description", "Keywords"],
  usercomment: ["description", "User comment"],
  label: ["description", "Label"],
  rating: ["description", "Rating"],
  orientation: ["orientation", "Orientation"],
}

/** Namespaces of structure, not properties. */
const XMP_SKIP_PREFIX = new Set(["rdf", "x", "xmlns", "xml", "stEvt", "stRef", "stDim", "stFnt", "xmpMM"])
const XMP_SKIP_LOCAL = new Set(["about", "parseType", "xmptk", "xmpmeta", "RDF", "Description", "Seq", "Bag", "Alt", "li", "lang", "resource", "format"])

/** `GPSLatitude` as `GPS latitude`, `LocationCreated` as `Location created`. */
const humanize = (local: string): string => {
  const words = local.replace(/^GPS/i, "GPS ").replace(/([a-z])([A-Z])/g, "$1 $2").trim()
  return words.charAt(0).toUpperCase() + words.slice(1).replace(/ ([A-Z])(?=[a-z])/g, (_, c: string) => ` ${c.toLowerCase()}`)
}
const MAX_XMP_TAGS = 20_000
/** Deepest element nesting tracked; deeper elements share their ancestor's owner. */
const MAX_XMP_DEPTH = 64
/** Longest property name kept; a longer one is cut (names are labels only). */
const MAX_XMP_NAME = 256

const prefixOf = (qname: string): string => {
  const colon = qname.indexOf(":")
  return colon < 0 ? "" : qname.slice(0, colon)
}
const localOf = (qname: string): string => qname.slice(qname.indexOf(":") + 1)

/**
 * Report one property. `inLocation`: it sits inside a location element
 * (`Iptc4xmpExt:LocationCreated` holding `CountryName`), so it is location
 * whatever its own name, as the relay blanks the whole element.
 */
const xmpProperty = (
  ctx: Ctx,
  raw: string,
  value: string | undefined,
  source: string,
  inLocation: boolean,
  prefixes: LocationPrefixes
): void => {
  const qname = cleanXmpName(raw).slice(-MAX_XMP_NAME)
  if (qname === "") return
  const prefix = prefixOf(qname)
  const local = localOf(qname)
  const own = isXmpLocationQName(raw, prefixes)
  if (!own && (XMP_SKIP_PREFIX.has(prefix) || XMP_SKIP_LOCAL.has(local) || qname.startsWith("xmlns"))) return
  if (inLocation || own) add(ctx, "location", source, humanize(local), value)
  else {
    const known = XMP_NAMES[local.toLowerCase()]
    if (known !== undefined) add(ctx, known[0], source, known[1], value)
    else add(ctx, "other", source, qname, value)
  }
}

const isNameChar = (c: number): boolean =>
  (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) || c === 0x5f || c === 0x2d || c === 0x3a || c === 0x2e || c >= 0x80

/**
 * The attributes of a tag body (after its name), read as exiftool and the
 * relay's check read them (../sanitize/xmp.ts): `each(rawName, value)`.
 * Linear.
 */
const attributes = (tag: string, from: number, each: (name: string, value: string) => void): void =>
  forEachXmpAttribute(tag, from, tag.length, finder(tag), (nameStart, nameEnd, end, valueStart) =>
    each(tag.slice(Math.max(nameStart, nameEnd - 4 * MAX_XMP_NAME), nameEnd), valueStart < 0 ? "" : tag.slice(valueStart, end - 1))
  )

interface Open {
  /** The nearest non-RDF element at or above this one: the owner of its text. */
  readonly owner: string | undefined
  /** Whether this element is, or sits inside, a location element. */
  readonly inLocation: boolean
}

/**
 * The properties of an XMP packet: attributes (`exif:Make="Apple"`) and
 * element text (`<dc:creator><rdf:Seq><rdf:li>Ann</rdf:li>` is `dc:creator`,
 * the nearest non-RDF element). Linear: tags are found with `indexOf`,
 * attributes by one scan, and each element's owner is kept on its stack entry.
 */
const readXmp = (ctx: Ctx, packet: Uint8Array, source: string): void => {
  if (xmpUnreadable(packet)) {
    add(ctx, "location", source, "XMP packet in an encoding this reader cannot check")
    return
  }
  const before = ctx.locations
  readXmpProperties(ctx, packet, source)
  // The relay's own check, which reads every name (past MAX_XMP_TAGS too).
  if (ctx.locations === before && xmpHasLocation(packet)) add(ctx, "location", source, "Location this reader cannot show")
}

const readXmpProperties = (ctx: Ctx, packet: Uint8Array, source: string): void => {
  const s = text(packet)
  const prefixes = xmpLocationPrefixes(s)
  const stack: Open[] = []
  // Elements opened past MAX_XMP_DEPTH: counted, and closed before the stack pops.
  let deeper = 0
  const top = (): Open | undefined => stack[stack.length - 1]
  // Items reported so far, listed or dropped.
  const count = (): number => ctx.items.length + ctx.dropped
  // The open location element outside any other: reported at its close when nothing inside it was.
  let owed: { readonly depth: number; readonly count: number; readonly local: string } | undefined
  let i = 0
  let tags = 0
  while (i < s.length && tags < MAX_XMP_TAGS) {
    const open = s.indexOf("<", i)
    if (open < 0) break
    const between = s.slice(i, open).trim()
    if (between !== "") {
      const at = top()
      if (at?.owner !== undefined) xmpProperty(ctx, at.owner, between, source, at.inLocation, prefixes)
    }
    const close = s.indexOf(">", open)
    if (close < 0) break
    tags++
    const tag = s.slice(open + 1, close)
    i = close + 1
    if (tag.startsWith("?") || tag.startsWith("!")) continue
    if (tag.startsWith("/")) {
      if (deeper > 0) deeper--
      else {
        stack.pop()
        // An empty location element (`<exif:GPSLatitude></exif:GPSLatitude>`) is still location.
        if (owed !== undefined && stack.length === owed.depth) {
          if (count() === owed.count) add(ctx, "location", source, humanize(owed.local))
          owed = undefined
        }
      }
      continue
    }
    let end = 0
    while (end < tag.length && isNameChar(tag.charCodeAt(end))) end++
    const name = tag.slice(0, Math.min(end, MAX_XMP_NAME))
    const parent = top()
    const outer = !(parent?.inLocation ?? false) && isXmpLocationQName(tag.slice(0, end), prefixes)
    const inLocation = (parent?.inLocation ?? false) || outer
    const before = count()
    attributes(tag, end, (attr, value) => xmpProperty(ctx, attr, value, source, inLocation, prefixes))
    if (tag.endsWith("/")) {
      if (outer && count() === before) add(ctx, "location", source, humanize(localOf(name)))
      continue
    }
    if (stack.length >= MAX_XMP_DEPTH) {
      // Too deep to track: a location element here is reported as it opens.
      deeper++
      if (outer) add(ctx, "location", source, humanize(localOf(name)))
    } else {
      if (outer) owed = { depth: stack.length, count: before, local: localOf(name) }
      stack.push({ owner: XMP_SKIP_PREFIX.has(prefixOf(name)) ? parent?.owner : name, inLocation })
    }
  }
  // A location element left open (or past MAX_XMP_TAGS) with nothing reported inside.
  if (owed !== undefined && count() === owed.count) add(ctx, "location", source, humanize(owed.local))
}

// =============================================================================
// IPTC, Photoshop, ICC
// =============================================================================

const IPTC: Record<number, readonly [MetadataCategory, string]> = {
  5: ["description", "Title"],
  25: ["description", "Keywords"],
  26: ["location", "Location code"],
  27: ["location", "Location name"],
  55: ["date", "Date created"],
  60: ["date", "Time created"],
  80: ["author", "By-line"],
  85: ["author", "By-line title"],
  90: ["location", "City"],
  92: ["location", "Sub-location"],
  95: ["location", "Province / state"],
  100: ["location", "Country code"],
  101: ["location", "Country"],
  105: ["description", "Headline"],
  110: ["author", "Credit"],
  115: ["author", "Source"],
  116: ["author", "Copyright"],
  120: ["description", "Caption"],
  122: ["author", "Caption writer"],
}

const readIptc = (ctx: Ctx, b: Uint8Array, source: string): void => {
  let i = 0
  while (i < b.length) {
    if (b[i] === 0x00) return
    if (b[i] !== 0x1c || i + 5 > b.length) {
      add(ctx, "other", source, "Unreadable IPTC")
      return
    }
    const record = byteAt(b, i + 1)
    const dataset = byteAt(b, i + 2)
    let len = be16(b, i + 3)
    let header = 5
    if ((len & 0x8000) !== 0) {
      const n = len & 0x7fff
      if (n === 0 || n > 4 || i + 5 + n > b.length) {
        add(ctx, "other", source, "Unreadable IPTC")
        return
      }
      len = 0
      for (let k = 0; k < n; k++) len = len * 256 + byteAt(b, i + 5 + k)
      header = 5 + n
    }
    const start = i + header
    const end = start + len
    if (end > b.length) {
      add(ctx, "other", source, "Unreadable IPTC")
      return
    }
    if (record === 2 && dataset !== 0) {
      const value = text(b.subarray(start, end))
      const known = IPTC[dataset]
      if (known !== undefined) {
        if (known[0] !== "location" || value.trim() !== "") add(ctx, known[0], source, known[1], value)
      } else add(ctx, "other", source, `IPTC 2:${dataset}`, value)
    }
    i = end
  }
}

const RESOURCE_SIGS = new Set(["8BIM", "PHUT", "AgHg", "DCSR", "MeSa"])

const readPhotoshop = (ctx: Ctx, b: Uint8Array, source: string, depth: number, read: ReadBlock): void => {
  let i = 0
  while (i < b.length) {
    if (!RESOURCE_SIGS.has(ascii(b, i, i + 4))) return
    if (i + 7 > b.length) return
    const id = be16(b, i + 4)
    const nameLen = byteAt(b, i + 6)
    const sizeAt = i + 6 + ((nameLen + 2) & ~1)
    if (sizeAt + 4 > b.length) return
    const size = be32(b, sizeAt)
    const start = sizeAt + 4
    const end = start + size
    if (end > b.length) {
      add(ctx, "other", source, "Unreadable Photoshop data")
      return
    }
    const data = b.subarray(start, end)
    if (id === 0x0404) read(ctx, "iptc", data, "IPTC", depth + 1)
    else if (id === 0x0422) read(ctx, "exif", data, `${source} EXIF`, depth + 1)
    else if (id === 0x0424) read(ctx, "xmp", data, `${source} XMP`, depth + 1)
    else if (id === 0x040f) read(ctx, "icc", data, source, depth + 1)
    else if (id === 0x0409 || id === 0x040c) add(ctx, "thumbnail", source, "Thumbnail", `${size} bytes`)
    i = end + (size & 1)
  }
}

/** An ICC profile: its description (`desc` v2 ASCII or `mluc` v4 UTF-16) when readable. */
const readIcc = (ctx: Ctx, b: Uint8Array, source: string): void => {
  let name: string | undefined
  if (b.length >= 132 && ascii(b, 36, 40) === "acsp") {
    const count = Math.min(be32(b, 128), 64)
    for (let k = 0; k < count; k++) {
      const at = 132 + 12 * k
      if (at + 12 > b.length || ascii(b, at, at + 4) !== "desc") continue
      const off = be32(b, at + 4)
      const size = be32(b, at + 8)
      if (off + size > b.length || size < 12) break
      const type = ascii(b, off, off + 4)
      if (type === "desc") name = text(b.subarray(off + 12, off + 12 + Math.min(be32(b, off + 8), size - 12)))
      else if (type === "mluc" && size >= 28) {
        const len = be32(b, off + 20)
        const str = be32(b, off + 24)
        let out = ""
        for (let j = 0; j + 1 < len && off + str + j + 1 < b.length && out.length < 120; j += 2) out += String.fromCharCode(be16(b, off + str + j))
        name = out
      }
      break
    }
  }
  add(ctx, "colour-profile", source, "Colour profile", name)
}

// =============================================================================
// Dispatch
// =============================================================================

/**
 * Read a block, charged to the Ctx budget. `jpeg` (an embedded thumbnail) is
 * read by `jpegSegments`, given by the caller so this module does not import
 * the format readers.
 */
export const makeReader = (jpegSegments: (ctx: Ctx, b: Uint8Array, source: string, depth: number) => void): ReadBlock => {
  const read: ReadBlock = (ctx, kind, data, source, depth) => {
    if (depth > MAX_DEPTH) {
      add(ctx, "other", source, "Metadata nested too deep to read")
      return
    }
    if (!charge(ctx, kind, data)) {
      if (ctx.bytes > ctx.maxBytes) add(ctx, "other", source, "More metadata than this reader reads")
      return
    }
    switch (kind) {
      case "tiff":
        return readTiff(ctx, data, source, depth, read)
      case "exif":
        return readTiff(ctx, ascii(data, 0, 5) === "Exif\0" ? data.subarray(6) : data, source, depth, read)
      case "xmp":
        return readXmp(ctx, data, source)
      case "iptc":
        return readIptc(ctx, data, source)
      case "photoshop":
        return readPhotoshop(ctx, data, source, depth, read)
      case "icc":
        return readIcc(ctx, data, source)
      case "jpeg":
        return jpegSegments(ctx, data, source, depth)
    }
  }
  return read
}
