/**
 * XMP under `keep` (stage 4), shared by the image, GIF and MP4 paths: an
 * allow-list. `xmpHasLocation` is the relay's check, `blankXmpLocation` the
 * sanitizer's.
 *
 * The packet is decoded once (one char per byte) and tokenized as XML in one
 * linear pass. Every element and attribute name is a short QName (at most
 * MAX_NAME chars, at most one colon) whose prefix resolves, through the
 * packet's `xmlns` declarations (an undeclared standard prefix keeps its
 * standard namespace), to a namespace of XMP_ALLOW and whose local
 * name that namespace lists (`dc` without `coverage`, `exif` without GPS and
 * SubjectLocation, `photoshop` without City/State/Country, Iptc4xmpCore
 * without Location/CountryCode/CiAdr*, Iptc4xmpExt only PersonInImage, Event
 * and DigitalSourceType, ...). A local name with a location stem
 * (`isXmpLocationName`) is never allowed. Any other property, in any other
 * namespace, is not shown to be free of location: the check counts it, the
 * sanitizer overwrites it with spaces (element or attribute; same length, so
 * no container offset moves).
 *
 * Text values of kept properties (at most TEXT_CAP chars each; longer is
 * location) go through `textHasLocation`. A base64 `xmpGImg:image` thumbnail
 * is decoded and checked as an embedded JPEG under the same `keep` rules.
 *
 * Unreadable, so the whole packet counts and is blanked: over MAX_XMP_BYTES,
 * UTF-16/32, a NUL before trailing padding, an `<?xml` encoding other than
 * UTF-8/ASCII, `<!DOCTYPE`/`<!ENTITY`/`<!ATTLIST` (any `<!` but a comment or
 * CDATA), a malformed tag or name, `<` or `>` inside an attribute value,
 * mismatched end tags, text outside the root, or a prefix bound to two URIs.
 */
import { thumbKeep } from "./exif.js"

/** Substrings of a local name that make it location. */
const LOCATION_STEMS =
  /gps|latitud|longitud|longtitud|latlon|latlng|locat|localit|geo|coordinat|altitud|county|countr|continent|island|waterbody|provinc|earthpos|ciadr|areacode|postalcode|postcode|worldregion|street/i

/** Whole words of a local name (or of free text) that make it location. */
const LOCATION_WORDS = new Set(["lat", "lon", "lng", "loc", "city", "state", "place"])

/** Largest XMP packet scanned; a larger one counts as carrying location. */
export const MAX_XMP_BYTES = 8 * 1024 * 1024

/** Longest text value checked by `textHasLocation`; a longer one counts as location. */
export const TEXT_CAP = 4096

/** Longest XMP element or attribute name read. */
const MAX_NAME = 128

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

/**
 * Coordinates written out: `40.4461, -79.9822`, `40 26 46.14 N`, `40°26'`, ISO
 * 6709 `+40.4461-079.9822`. Every repeat between fixed parts is bounded, so no
 * input backtracks more than a few steps per position.
 */
const COORDINATE =
  /[-+]?\d{1,3}\.\d{3,}[ \t\r\n]{0,8}[,;/ ][ \t\r\n]{0,8}[-+]?\d{1,3}\.\d{3,}|\d{1,3}[ \t]{0,4}(?:°|º|deg\b)|\b\d{1,3}(?:[ ,]\d{1,2}){1,2}(?:\.\d+)?\s?[NS]\b|[+-]\d{2}(?:\.\d+)?[+-]\d{3}(?:\.\d+)?/

/**
 * Whether a short free-text value (a comment, a PNG text value, an EXIF or
 * IPTC string, an XMP value) names a place or a position: a location stem or
 * word, or a written-out coordinate. Text over TEXT_CAP chars is not scanned
 * and counts as location.
 */
export const textHasLocation = (text: string): boolean =>
  text.length > TEXT_CAP || LOCATION_STEMS.test(text) || COORDINATE.test(text) || words(text).some((w) => LOCATION_WORDS.has(w))

// =============================================================================
// The allow-list
// =============================================================================

const RDF = "http://www.w3.org/1999/02/22-rdf-syntax-ns#"
const XML_NS = "http://www.w3.org/XML/1998/namespace"
const GIMG = "http://ns.adobe.com/xap/1.0/g/img/"

const list = (names: string): ReadonlySet<string> => new Set(names.split(/\s+/).filter((n) => n !== ""))

/** Namespace URI -> allowed local names (`"any"`: every name without a location stem). */
const XMP_ALLOW: ReadonlyMap<string, ReadonlySet<string> | "any"> = new Map<string, ReadonlySet<string> | "any">([
  ["adobe:ns:meta/", list("xmpmeta xapmeta xmptk xaptk")],
  [RDF, list("RDF Description Seq Bag Alt li about parseType resource value nodeID datatype")],
  [XML_NS, list("lang")],
  ["http://purl.org/dc/elements/1.1/", list("contributor creator date description format identifier language publisher relation rights source subject title type")],
  ["http://ns.adobe.com/xap/1.0/", list("Advisory BaseURL CreateDate CreatorTool Identifier Label MetadataDate ModifyDate Nickname Rating RatingPercent Thumbnails")],
  [GIMG, list("width height format image")],
  ["http://ns.adobe.com/xap/1.0/rights/", list("Certificate Marked Owner UsageTerms WebStatement")],
  ["http://ns.adobe.com/xap/1.0/mm/", list("DocumentID InstanceID OriginalDocumentID History DerivedFrom Ingredients VersionID Versions RenditionClass RenditionParams ManagedFrom Manager ManageTo ManageUI ManagerVariant PreservedFileName Pantry Manifest SaveID LastURL")],
  ["http://ns.adobe.com/xap/1.0/sType/ResourceEvent#", list("action changed instanceID parameters softwareAgent when")],
  ["http://ns.adobe.com/xap/1.0/sType/ResourceRef#", "any"],
  ["http://ns.adobe.com/xap/1.0/sType/Dimensions#", list("w h unit")],
  ["http://ns.adobe.com/xmp/note/", list("HasExtendedXMP")],
  ["http://ns.adobe.com/tiff/1.0/", list("ImageWidth ImageLength BitsPerSample Compression PhotometricInterpretation Orientation SamplesPerPixel PlanarConfiguration YCbCrSubSampling YCbCrPositioning XResolution YResolution ResolutionUnit WhitePoint PrimaryChromaticities YCbCrCoefficients ReferenceBlackWhite DateTime ImageDescription Make Model Software Artist Copyright NativeDigest")],
  ["http://ns.adobe.com/exif/1.0/", list(`ExifVersion FlashpixVersion ColorSpace ComponentsConfiguration CompressedBitsPerPixel PixelXDimension PixelYDimension
    UserComment DateTimeOriginal DateTimeDigitized ExposureTime FNumber ExposureProgram ISOSpeedRatings ShutterSpeedValue ApertureValue
    BrightnessValue ExposureBiasValue MaxApertureValue SubjectDistance MeteringMode LightSource Flash FocalLength FocalPlaneXResolution
    FocalPlaneYResolution FocalPlaneResolutionUnit ExposureIndex SensingMethod FileSource SceneType CustomRendered ExposureMode WhiteBalance
    DigitalZoomRatio FocalLengthIn35mmFilm SceneCaptureType GainControl Contrast Saturation Sharpness SubjectDistanceRange ImageUniqueID
    NativeDigest Fired Return Mode Function RedEyeMode`)],
  ["http://cipa.jp/exif/1.0/", list(`Gamma PhotographicSensitivity SensitivityType StandardOutputSensitivity RecommendedExposureIndex ISOSpeed
    CameraOwnerName BodySerialNumber LensSpecification LensMake LensModel LensSerialNumber InteroperabilityIndex CompositeImage
    CompositeImageCount CompositeImageExposureTimes`)],
  ["http://ns.adobe.com/exif/1.0/aux/", "any"],
  ["http://ns.adobe.com/camera-raw-settings/1.0/", "any"],
  ["http://ns.adobe.com/photoshop/1.0/", list(`AuthorsPosition CaptionWriter Category ColorMode Credit DateCreated DocumentAncestors Headline History
    ICCProfile Instructions LegacyIPTCDigest SidecarForExtension Source SupplementalCategories TextLayers LayerName LayerText
    TransmissionReference Urgency EmbeddedXMPDigest`)],
  ["http://iptc.org/std/Iptc4xmpCore/1.0/xmlns/", list("CreatorContactInfo CiEmailWork CiTelWork CiUrlWork IntellectualGenre Scene SubjectCode AltTextAccessibility ExtDescrAccessibility")],
  ["http://iptc.org/std/Iptc4xmpExt/2008-02-29/", list("PersonInImage Event DigitalSourceType")],
  ["http://ns.adobe.com/xmp/1.0/DynamicMedia/", "any"],
  ["http://ns.adobe.com/lightroom/1.0/", list("hierarchicalSubject")],
])

/** The standard prefix of each allowed namespace: what an undeclared prefix means (as exiftool reads it). */
const STANDARD_PREFIXES: ReadonlyMap<string, string> = new Map([
  ["x", "adobe:ns:meta/"],
  ["rdf", RDF],
  ["xml", XML_NS],
  ["dc", "http://purl.org/dc/elements/1.1/"],
  ["xmp", "http://ns.adobe.com/xap/1.0/"],
  ["xap", "http://ns.adobe.com/xap/1.0/"],
  ["xmpGImg", GIMG],
  ["xmpRights", "http://ns.adobe.com/xap/1.0/rights/"],
  ["xmpMM", "http://ns.adobe.com/xap/1.0/mm/"],
  ["stEvt", "http://ns.adobe.com/xap/1.0/sType/ResourceEvent#"],
  ["stRef", "http://ns.adobe.com/xap/1.0/sType/ResourceRef#"],
  ["stDim", "http://ns.adobe.com/xap/1.0/sType/Dimensions#"],
  ["xmpNote", "http://ns.adobe.com/xmp/note/"],
  ["tiff", "http://ns.adobe.com/tiff/1.0/"],
  ["exif", "http://ns.adobe.com/exif/1.0/"],
  ["exifEX", "http://cipa.jp/exif/1.0/"],
  ["aux", "http://ns.adobe.com/exif/1.0/aux/"],
  ["crs", "http://ns.adobe.com/camera-raw-settings/1.0/"],
  ["photoshop", "http://ns.adobe.com/photoshop/1.0/"],
  ["Iptc4xmpCore", "http://iptc.org/std/Iptc4xmpCore/1.0/xmlns/"],
  ["Iptc4xmpExt", "http://iptc.org/std/Iptc4xmpExt/2008-02-29/"],
  ["xmpDM", "http://ns.adobe.com/xmp/1.0/DynamicMedia/"],
  ["lr", "http://ns.adobe.com/lightroom/1.0/"],
])

/** Names whose value is not free text: not run through `textHasLocation`. */
const NOT_TEXT = new Set(["adobe:ns:meta/ xmptk", "adobe:ns:meta/ xaptk"])

const allowed = (uri: string | undefined, local: string): boolean => {
  if (uri === undefined) return false
  const names = XMP_ALLOW.get(uri)
  if (names === undefined) return false
  if (uri === RDF || uri === XML_NS || uri === "adobe:ns:meta/") return (names as ReadonlySet<string>).has(local)
  if (isXmpLocationName(local)) return false
  return names === "any" || names.has(local)
}

// =============================================================================
// The tokenizer
// =============================================================================

const decoder = new TextDecoder("latin1")

const isNameStart = (c: number): boolean => (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) || c === 0x5f || c >= 0x80
const isNameCharStrict = (c: number): boolean =>
  isNameStart(c) || (c >= 0x30 && c <= 0x39) || c === 0x2d || c === 0x2e
const isWs = (c: number): boolean => c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d

const ENTITIES: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" }

/** XML character and entity references resolved (an unknown one stays as written). */
const unescape = (s: string): string =>
  s.indexOf("&") < 0
    ? s
    : s.replace(/&(#x[0-9a-fA-F]{1,6}|#[0-9]{1,7}|amp|lt|gt|quot|apos);/g, (_, e: string) => {
        if (e[0] !== "#") return ENTITIES[e] ?? ""
        const code = e[1] === "x" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10)
        return code <= 0x10ffff ? String.fromCodePoint(code) : ""
      })

/**
 * Whether a base64 `xmpGImg:image` (whitespace and `&#xA;` allowed) is free of
 * location: a JPEG must be clean under `keep`; another image container is
 * not; bytes that are no image container (no reader parses metadata from
 * them) are.
 */
const cleanThumb = (raw: string, depth: number): boolean => {
  const b64 = unescape(raw).replace(/[ \t\r\n]/g, "")
  let bin: string
  try {
    bin = atob(b64)
  } catch {
    return false
  }
  if (bin.startsWith("\xff\xd8")) {
    const bytes = new Uint8Array(bin.length)
    for (let k = 0; k < bin.length; k++) bytes[k] = bin.charCodeAt(k)
    return thumbKeep(bytes, depth + 1) === "clean"
  }
  // Not a JPEG: any other image container (PNG, GIF, WebP, TIFF) could carry its own metadata.
  return !/^(?:\x89PNG|GIF8|RIFF|II\*\0|MM\0\*)/.test(bin)
}

interface Open {
  readonly name: string
  readonly start: number
  /** Namespace URI and local name, for the text check. */
  readonly key: string
  /** Not allowed (or inside one that is not): the whole element goes, nothing inside is checked. */
  readonly removed: boolean
  /** Ranges of direct text content. */
  readonly text: Array<readonly [number, number]>
}

/**
 * The ranges of `s` that `keep` must blank (each a property, element or
 * attribute), or undefined when the packet cannot be read. One linear pass.
 */
const scanXmp = (s: string, depth: number): Array<readonly [number, number]> | undefined => {
  const out: Array<readonly [number, number]> = []
  // Declared prefixes (each bound to one URI only); an undeclared one has its standard meaning.
  const ns = new Map<string, string>()
  const stack: Open[] = []
  let i = 0
  const n = s.length
  // A UTF-8 byte-order mark (as latin1).
  if (s.startsWith("ï»¿")) i = 3
  const readName = (from: number): number => {
    // Returns the end of a QName at `from` (or -1).
    let k = from
    let colons = 0
    if (k >= n || !isNameStart(s.charCodeAt(k))) return -1
    while (k < n) {
      const c = s.charCodeAt(k)
      if (c === 0x3a) {
        colons++
        if (colons > 1 || k + 1 >= n || !isNameStart(s.charCodeAt(k + 1))) return -1
      } else if (!isNameCharStrict(c)) break
      k++
    }
    return k - from > MAX_NAME ? -1 : k
  }
  const resolve = (qname: string, element: boolean): [uri: string | undefined, local: string] => {
    const colon = qname.indexOf(":")
    if (colon < 0) return [element ? undefined : qname === "about" ? RDF : undefined, qname]
    const prefix = qname.slice(0, colon)
    return [ns.get(prefix) ?? STANDARD_PREFIXES.get(prefix), qname.slice(colon + 1)]
  }
  const textBad = (key: string, value: string): boolean => {
    if (NOT_TEXT.has(key)) return false
    if (key === `${GIMG} image`) return !cleanThumb(value, depth)
    return value.length > TEXT_CAP || textHasLocation(unescape(value))
  }
  while (i < n) {
    const lt = s.indexOf("<", i)
    const textEnd = lt < 0 ? n : lt
    if (textEnd > i) {
      const top = stack[stack.length - 1]
      if (top === undefined) {
        for (let k = i; k < textEnd; k++) {
          const c = s.charCodeAt(k)
          if (!isWs(c) && c !== 0) return undefined
        }
      } else if (!top.removed) top.text.push([i, textEnd])
    }
    if (lt < 0) break
    const c1 = s.charCodeAt(lt + 1)
    if (c1 === 0x3f) {
      // <? ... ?>
      const end = s.indexOf("?>", lt + 2)
      if (end < 0) return undefined
      if (s.startsWith("<?xml", lt) && isWs(s.charCodeAt(lt + 5))) {
        const enc = /encoding\s*=\s*["']([^"']*)["']/.exec(s.slice(lt, end))
        if (enc !== null && !["utf-8", "utf8", "us-ascii", "ascii"].includes((enc[1] ?? "").toLowerCase())) return undefined
      }
      i = end + 2
      continue
    }
    if (c1 === 0x21) {
      if (s.startsWith("<!--", lt)) {
        const end = s.indexOf("-->", lt + 4)
        if (end < 0) return undefined
        i = end + 3
        continue
      }
      if (s.startsWith("<![CDATA[", lt)) {
        const end = s.indexOf("]]>", lt + 9)
        const top = stack[stack.length - 1]
        if (end < 0 || top === undefined) return undefined
        if (!top.removed) top.text.push([lt + 9, end])
        i = end + 3
        continue
      }
      return undefined
    }
    if (c1 === 0x2f) {
      // </name>
      const nameEnd = readName(lt + 2)
      if (nameEnd < 0) return undefined
      let k = nameEnd
      while (k < n && isWs(s.charCodeAt(k))) k++
      if (s.charCodeAt(k) !== 0x3e) return undefined
      const open = stack.pop()
      if (open === undefined || open.name !== s.slice(lt + 2, nameEnd)) return undefined
      const parent = stack[stack.length - 1]
      if (open.removed) {
        if (parent === undefined || !parent.removed) out.push([open.start, k + 1])
      } else if (open.text.length > 0) {
        let total = 0
        for (const [a, b] of open.text) total += b - a
        const value = open.text.length === 1 ? s.slice(open.text[0]?.[0], open.text[0]?.[1]) : open.text.map(([a, b]) => s.slice(a, b)).join("")
        if (value.trim() !== "" && (total > (open.key === `${GIMG} image` ? MAX_XMP_BYTES : TEXT_CAP) || textBad(open.key, value))) out.push([open.start, k + 1])
      }
      i = k + 1
      continue
    }
    // <name attr="value" ...> or />
    const nameEnd = readName(lt + 1)
    if (nameEnd < 0) return undefined
    const name = s.slice(lt + 1, nameEnd)
    const attrs: Array<readonly [nameStart: number, nameEnd: number, valueStart: number, valueEnd: number]> = []
    let k = nameEnd
    let empty = false
    for (;;) {
      let ws = false
      while (k < n && isWs(s.charCodeAt(k))) {
        k++
        ws = true
      }
      if (k >= n) return undefined
      const c = s.charCodeAt(k)
      if (c === 0x3e) {
        k++
        break
      }
      if (c === 0x2f) {
        if (s.charCodeAt(k + 1) !== 0x3e) return undefined
        empty = true
        k += 2
        break
      }
      if (!ws) return undefined
      const aEnd = readName(k)
      if (aEnd < 0) return undefined
      let v = aEnd
      while (v < n && isWs(s.charCodeAt(v))) v++
      if (s.charCodeAt(v) !== 0x3d) return undefined
      v++
      while (v < n && isWs(s.charCodeAt(v))) v++
      const q = s[v]
      if (q !== '"' && q !== "'") return undefined
      const close = s.indexOf(q, v + 1)
      if (close < 0) return undefined
      const value = s.slice(v + 1, close)
      if (value.includes("<") || value.includes(">")) return undefined
      attrs.push([k, aEnd, v + 1, close])
      k = close + 1
    }
    // Namespace declarations first: they apply to this element's own names.
    for (const [a0, a1, v0, v1] of attrs) {
      const an = s.slice(a0, a1)
      if (!an.startsWith("xmlns:")) continue
      const prefix = an.slice(6)
      const uri = s.slice(v0, v1)
      if (prefix === "xml" || prefix === "xmlns") return undefined
      const was = ns.get(prefix)
      if (was !== undefined && was !== uri) return undefined
      ns.set(prefix, uri)
    }
    const parent = stack[stack.length - 1]
    const inRemoved = parent?.removed ?? false
    const [uri, local] = resolve(name, true)
    const removed = inRemoved || !allowed(uri, local)
    if (!removed) {
      for (const [a0, a1, v0, v1] of attrs) {
        const an = s.slice(a0, a1)
        if (an === "xmlns" || an.startsWith("xmlns:")) continue
        const [au, al] = resolve(an, false)
        if (!allowed(au, al) || textBad(`${au} ${al}`, s.slice(v0, v1))) out.push([a0, v1 + 1])
      }
    }
    if (empty) {
      if (removed && !inRemoved) out.push([lt, k])
    } else {
      stack.push({ name, start: lt, key: `${uri} ${local}`, removed, text: [] })
    }
    i = k
  }
  return stack.length === 0 ? out : undefined
}


// =============================================================================
// Name helpers for ../inspect (labels only; the check above is the gate)
// =============================================================================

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


/** Whether the packet is something other than ASCII/UTF-8 text (trailing NUL padding allowed). */
export const xmpUnreadable = (packet: Uint8Array): boolean => {
  if ((packet[0] === 0xfe && packet[1] === 0xff) || (packet[0] === 0xff && packet[1] === 0xfe)) return true
  let end = packet.length
  while (end > 0 && packet[end - 1] === 0) end--
  return packet.subarray(0, end).includes(0)
}


const scanPacket = (packet: Uint8Array, depth: number): Array<readonly [number, number]> | undefined =>
  packet.length > MAX_XMP_BYTES || xmpUnreadable(packet) ? undefined : scanXmp(decoder.decode(packet), depth)

/** Whether an XMP packet carries anything outside the allow-list (or cannot be read). `depth`: nesting, for thumbnails. */
export const xmpHasLocation = (packet: Uint8Array, depth = 0): boolean => {
  const found = scanPacket(packet, depth)
  return found === undefined || found.length > 0
}

/** Whether `packet` is all spaces (what blanking leaves of a packet it cannot read). */
export const xmpBlank = (packet: Uint8Array): boolean => packet.every((c) => c === 0x20)

/**
 * A copy of `packet` with every property outside the allow-list overwritten
 * by spaces (same length); all spaces when it cannot be read. A clean packet
 * comes back as is.
 */
export const blankXmpLocation = (packet: Uint8Array, depth = 0): Uint8Array => {
  const found = scanPacket(packet, depth)
  if (found !== undefined && found.length === 0) return packet
  const out = packet.slice()
  if (found === undefined) return out.fill(0x20)
  for (const [start, end] of found) out.fill(0x20, start, end)
  const again = scanPacket(out, depth)
  if (again === undefined || again.length > 0) out.fill(0x20)
  return out
}
