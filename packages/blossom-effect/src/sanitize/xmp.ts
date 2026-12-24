/**
 * Location in XMP packets (stage 4), shared by the image and MP4 paths: detect
 * it (the relay's check under `keep`) and blank it (the sanitizer's `keep`).
 *
 * Names are read the way exiftool reads them:
 * - an element name is the run of name characters (`[-\w:.\x80-\xff]`) after
 *   `<`, ending at any other character (`<exif:GPSLatitude,>` is
 *   `exif:GPSLatitude`);
 * - an attribute name is any run of non-space characters before `=` (a quote
 *   after `=` makes it a property), with or without whitespace before it
 *   (`rdf:about=""exif:GPSLatitude="..."`), and with non-name characters
 *   stripped before it is tested. Attributes are scanned twice: per tag, as
 *   exiftool does (a tag's attributes end at its first `>`), and across the
 *   whole packet, as a quote-aware reader would.
 *
 * A name is location (`isXmpLocationName`, on the local name after the last
 * `:`) when it contains one of the stems in LOCATION_STEMS (GPS, latitude,
 * longitude, location, locality, geo, coordinate, altitude, county, country,
 * continent, island, water body, province, EarthPos, CiAdr, area code, postal
 * code, world region, street), or one of its words (split at case changes and
 * punctuation) is `lat`, `lon`, `lng`, `loc`, `city`, `state` or `place`. Short
 * stems are whole words so that `crs:AutoLateralCA`, `dc:relation`,
 * `crs:LocalExposure` or `photoshop:Opacity` are not location. Every property
 * in the Darwin Core namespace (`dwc:`, or any prefix bound to
 * `http://rs.tdwg.org/dwc/`) is location too. Over-matching a property only
 * costs that property under `keep`.
 *
 * A packet that is not ASCII/UTF-8 (a UTF-16/32 byte-order mark, or a NUL byte
 * before the trailing NUL padding some writers add) cannot be read by these
 * patterns, so it counts as carrying location. So does a packet over
 * MAX_XMP_BYTES (refused under `keep`, dropped by the sanitizer), and one that
 * binds the Darwin Core namespace as its default namespace.
 *
 * Blanking overwrites each property (attribute or whole element) with spaces,
 * so the packet keeps its length and no container offset or length changes.
 * When targeted blanking leaves anything detectable, the whole packet becomes
 * spaces (same length).
 *
 * Every scan is linear: names are runs found once, `>` and quotes are found
 * with a cached `indexOf`, and an attribute name is walked back only to the
 * end of the previous attribute.
 *
 * Bytes are read as latin1 (one char per byte), so UTF-8 content outside the
 * matches is untouched byte for byte.
 */

/** Substrings of a local name that make it location. */
const LOCATION_STEMS =
  /gps|latitud|longitud|longtitud|latlon|latlng|locat|localit|geo|coordinat|altitud|county|countr|continent|island|waterbody|provinc|earthpos|ciadr|areacode|postalcode|postcode|worldregion|street/i

/** Whole words of a local name (or of free text) that make it location. */
const LOCATION_WORDS = new Set(["lat", "lon", "lng", "loc", "city", "state", "place"])

/** Largest XMP packet scanned; a larger one counts as carrying location. */
export const MAX_XMP_BYTES = 8 * 1024 * 1024

/** `GPSLatitude` -> `gps latitude`, `CiAdrCity` -> `ci adr city`, `geo_lat` -> `geo lat`. */
const words = (name: string): string[] =>
  name
    .replace(/([a-z])([A-Z])/g, "$1 $2")
    .replace(/([A-Z])([A-Z][a-z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z]+/)

/** Whether an XMP property's local name (no prefix) is a location property. */
export const isXmpLocationName = (local: string): boolean =>
  LOCATION_STEMS.test(local) || words(local).some((w) => LOCATION_WORDS.has(w))

/** Coordinates written out: `40.4461, -79.9822`, `40 26 46.14 N`, `40°26'`, ISO 6709 `+40.4461-079.9822`. */
const COORDINATE =
  /[-+]?\d{1,3}\.\d{3,}\s*[,;/ ]\s*[-+]?\d{1,3}\.\d{3,}|\d{1,3}\s*(?:°|º|deg\b)|\b\d{1,3}(?:[ ,]\d{1,2}){1,2}(?:\.\d+)?\s?[NS]\b|[+-]\d{2}(?:\.\d+)?[+-]\d{3}(?:\.\d+)?/

/**
 * Whether free text (a JPEG or GIF comment, a PNG text value) names a place or
 * a position: a location stem or word, or a written-out coordinate.
 */
export const textHasLocation = (text: string): boolean =>
  LOCATION_STEMS.test(text) || COORDINATE.test(text) || words(text).some((w) => LOCATION_WORDS.has(w))

const isNameChar = (c: number): boolean =>
  (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) || c === 0x5f || c === 0x2d || c === 0x3a || c === 0x2e || c >= 0x80

const isSpace = (c: number): boolean => c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d

/** `raw` without the characters a name cannot hold. */
export const cleanXmpName = (raw: string): string => {
  let out = ""
  for (let k = 0; k < raw.length; k++) if (isNameChar(raw.charCodeAt(k))) out += raw[k]
  return out
}

/** Prefixes bound to the Darwin Core namespace; `"default"` when it is the default namespace. */
export type LocationPrefixes = ReadonlySet<string> | "default"

const DWC = /xmlns(?::([-\w.\x80-\xff]+))?\s*=\s*["']\s*https?:\/\/rs\.tdwg\.org\/dwc/gi

/** The prefixes whose every property is location: `dwc` and any prefix bound to Darwin Core. */
export const xmpLocationPrefixes = (text: string): LocationPrefixes => {
  const out = new Set(["dwc"])
  if (!/rs\.tdwg\.org\/dwc/i.test(text)) return out
  DWC.lastIndex = 0
  for (let m = DWC.exec(text); m !== null; m = DWC.exec(text)) {
    if (m[1] === undefined) return "default"
    out.add(m[1].toLowerCase())
  }
  return out
}

const qnameIsLocation = (name: string, prefixes: LocationPrefixes): boolean => {
  if (name === "") return false
  const first = name.indexOf(":")
  const prefix = first < 0 ? "" : name.slice(0, first).toLowerCase()
  // A namespace declaration is not a property.
  if (prefix === "xmlns" || name.toLowerCase() === "xmlns") return false
  if (prefix !== "" && prefixes !== "default" && prefixes.has(prefix)) return true
  return isXmpLocationName(name.slice(name.lastIndexOf(":") + 1))
}

/**
 * Whether a raw element or attribute name (as found, before cleaning) names a
 * location property: the whole run cleaned, and each part between quotes or
 * angle brackets cleaned (a reader may start the name after any of them).
 */
export const isXmpLocationQName = (raw: string, prefixes: LocationPrefixes = new Set(["dwc"])): boolean => {
  if (qnameIsLocation(cleanXmpName(raw), prefixes)) return true
  if (!/["'<>]/.test(raw)) return false
  return raw.split(/["'<>]/).some((part) => qnameIsLocation(cleanXmpName(part), prefixes))
}

const latin1 = (bytes: Uint8Array): string => {
  let out = ""
  for (let i = 0; i < bytes.length; i += 8192) out += String.fromCharCode(...bytes.subarray(i, i + 8192))
  return out
}

/** `text.indexOf(ch, from)`, remembering the last answer per character (searches mostly move forward). */
export const finder = (text: string): ((ch: string, from: number) => number) => {
  const last = new Map<string, readonly [number, number]>()
  return (ch, from) => {
    const hit = last.get(ch)
    if (hit !== undefined && hit[0] <= from && (hit[1] < 0 || hit[1] >= from)) return hit[1]
    const at = text.indexOf(ch, from)
    last.set(ch, [from, at])
    return at
  }
}

type Find = ReturnType<typeof finder>

/**
 * The attributes in `[from, to)` of `text`, read like exiftool's
 * `(\S+?)\s*=\s*(['"])(.*?)\2`: `each(nameStart, nameEnd, end, valueStart)`,
 * where `end` is after the closing quote and `valueStart` after the opening
 * one, or `end` is after `=` and `valueStart` -1 when there is no quoted
 * value (an unquoted or unclosed value still counts here, to refuse when
 * unsure).
 * Returns early when `each` returns true. Linear.
 */
export const forEachXmpAttribute = (
  text: string,
  from: number,
  to: number,
  find: Find,
  each: (nameStart: number, nameEnd: number, end: number, valueStart: number) => boolean | void
): void => {
  let pos = from
  for (;;) {
    const eq = find("=", pos)
    if (eq < 0 || eq >= to) return
    let nameEnd = eq
    while (nameEnd > pos && isSpace(text.charCodeAt(nameEnd - 1))) nameEnd--
    let nameStart = nameEnd
    while (nameStart > pos && !isSpace(text.charCodeAt(nameStart - 1))) nameStart--
    let v = eq + 1
    while (v < to && isSpace(text.charCodeAt(v))) v++
    const q = text[v]
    let end = eq + 1
    let valueStart = -1
    if (v < to && (q === '"' || q === "'")) {
      const close = find(q, v + 1)
      if (close >= 0 && close < to) {
        end = close + 1
        valueStart = v + 1
      }
    }
    if (nameStart < nameEnd && each(nameStart, nameEnd, end, valueStart) === true) return
    pos = end
  }
}

/** Start of an element: `<` and its name run (any `<?`, `</`, `<!` has none). */
const OPEN = /<([-\w:.\x80-\xff]+)/g

interface Found {
  readonly elements: Array<readonly [number, number]>
  readonly attributes: Array<readonly [number, number]>
  any: boolean
}

/**
 * Location properties in `text`: element names (every `<name`), attributes per
 * tag (to its first `>`) and attributes across the whole text. With `first`,
 * stops at the first one (detection); else collects attribute ranges.
 */
const scanAttributes = (text: string, prefixes: LocationPrefixes, first: boolean, found: Found): void => {
  const find = finder(text)
  const visit = (nameStart: number, nameEnd: number, end: number): boolean => {
    if (!isXmpLocationQName(text.slice(nameStart, nameEnd), prefixes)) return false
    found.any = true
    found.attributes.push([nameStart, end])
    return first
  }
  // Per tag, as exiftool: `<name([^>]*)>`, the next tag searched after its `>`.
  let at = 0
  while (at < text.length) {
    OPEN.lastIndex = at
    const m = OPEN.exec(text)
    if (m === null) break
    const nameEnd = m.index + m[0].length
    const gt = find(">", nameEnd)
    const end = gt < 0 ? text.length : gt
    forEachXmpAttribute(text, nameEnd, end, find, visit)
    if (first && found.any) return
    at = end + 1
  }
  // The whole text, quote-aware (a value may hold `>`).
  forEachXmpAttribute(text, 0, text.length, finder(text), visit)
}

/** Whether the packet is something other than ASCII/UTF-8 text (trailing NUL padding allowed). */
export const xmpUnreadable = (packet: Uint8Array): boolean => {
  if ((packet[0] === 0xfe && packet[1] === 0xff) || (packet[0] === 0xff && packet[1] === 0xfe)) return true
  let end = packet.length
  while (end > 0 && packet[end - 1] === 0) end--
  return packet.subarray(0, end).includes(0)
}

const elementHasLocation = (text: string, prefixes: LocationPrefixes): boolean => {
  OPEN.lastIndex = 0
  for (let m = OPEN.exec(text); m !== null; m = OPEN.exec(text)) if (isXmpLocationQName(m[1] ?? "", prefixes)) return true
  return false
}

const textHasXmpLocation = (text: string): boolean => {
  const prefixes = xmpLocationPrefixes(text)
  if (prefixes === "default") return true
  if (elementHasLocation(text, prefixes)) return true
  const found: Found = { elements: [], attributes: [], any: false }
  scanAttributes(text, prefixes, true, found)
  return found.any
}

/** Whether an XMP packet carries any location property (or cannot be read). */
export const xmpHasLocation = (packet: Uint8Array): boolean => {
  if (packet.length > MAX_XMP_BYTES || xmpUnreadable(packet)) return true
  return textHasXmpLocation(latin1(packet))
}

/** Ranges of every location element `<name .../>` or `<name ...>...</name>`. */
const elements = (text: string, prefixes: LocationPrefixes): Array<readonly [number, number]> => {
  const out: Array<readonly [number, number]> = []
  const missing = new Set<string>()
  // The first `>` after the last open searched: still the first `>` after any later open before it.
  let gt = -1
  OPEN.lastIndex = 0
  for (let m = OPEN.exec(text); m !== null; m = OPEN.exec(text)) {
    const name = m[1] ?? ""
    if (!isXmpLocationQName(name, prefixes)) continue
    if (gt < m.index) gt = text.indexOf(">", m.index)
    if (gt < 0) break
    if (text.charCodeAt(gt - 1) === 0x2f) {
      out.push([m.index, gt + 1])
      OPEN.lastIndex = gt + 1
      continue
    }
    if (missing.has(name)) continue
    const close = text.indexOf(`</${name}`, gt)
    const closeGt = close < 0 ? -1 : text.indexOf(">", close)
    if (closeGt < 0) {
      missing.add(name)
      if (missing.size > 16) break
      continue
    }
    out.push([m.index, closeGt + 1])
    OPEN.lastIndex = closeGt + 1
  }
  return out
}

/** A copy of `packet` with every location property overwritten by spaces (same length). */
export const blankXmpLocation = (packet: Uint8Array): Uint8Array => {
  const out = packet.slice()
  if (packet.length > MAX_XMP_BYTES) return out.fill(0x20)
  if (!xmpHasLocation(packet)) return out
  if (!xmpUnreadable(packet)) {
    const text = latin1(packet)
    const prefixes = xmpLocationPrefixes(text)
    if (prefixes !== "default") {
      for (const [start, end] of elements(text, prefixes)) out.fill(0x20, start, end)
      const found: Found = { elements: [], attributes: [], any: false }
      scanAttributes(latin1(out), prefixes, false, found)
      for (const [start, end] of found.attributes) out.fill(0x20, start, end)
    }
  }
  if (xmpHasLocation(out)) out.fill(0x20)
  return out
}
