/**
 * Content validation for Buzz-compatible media uploads.
 *
 * Ports the rules of `buzz-media/src/validation.rs` that a Worker can enforce
 * without native image or video codecs: magic-byte sniffing (the request
 * `Content-Type` is never trusted), the image and generic-file MIME policy,
 * size caps, the pixel-count bomb check, the metadata-free image allowlists
 * (JPEG, PNG, WebP, GIF) and the constrained H.264/AAC MP4 box allowlist.
 *
 * Not ported: thumbnail generation and blurhash (they need an image decoder).
 */

/** A rejected upload. `status` is the HTTP status Buzz answers with. */
export class MediaError extends Error {
  constructor(
    readonly status: number,
    message: string
  ) {
    super(message)
  }
}

const unauthorized = (): MediaError => new MediaError(401, "authentication failed")
export const invalidImage = (): MediaError => new MediaError(422, "invalid image")
export const metadataForbidden = (): MediaError => new MediaError(422, "metadata forbidden")
const invalidVideo = (): MediaError => new MediaError(422, "invalid video")
const disallowed = (mime: string): MediaError =>
  new MediaError(415, `disallowed content type: ${mime}`)

export { unauthorized }

// =============================================================================
// Sniffing
// =============================================================================

/** A sniffed content type and the file extension it is stored under. */
export interface Sniffed {
  readonly mime: string
  readonly ext: string
}

const byteAt = (bytes: Uint8Array, i: number): number => bytes[i] ?? 0

const startsWith = (bytes: Uint8Array, sig: readonly number[], at = 0): boolean =>
  bytes.length >= at + sig.length && sig.every((v, i) => bytes[at + i] === v)

const ascii = (bytes: Uint8Array, start: number, end: number): string => {
  let out = ""
  for (let i = start; i < Math.min(end, bytes.length); i++) out += String.fromCharCode(byteAt(bytes, i))
  return out
}

const be32 = (bytes: Uint8Array, i: number): number =>
  ((byteAt(bytes, i) << 24) | (byteAt(bytes, i + 1) << 16) | (byteAt(bytes, i + 2) << 8) | byteAt(bytes, i + 3)) >>> 0

const le32 = (bytes: Uint8Array, i: number): number =>
  (byteAt(bytes, i) | (byteAt(bytes, i + 1) << 8) | (byteAt(bytes, i + 2) << 16) | (byteAt(bytes, i + 3) << 24)) >>> 0

const le16 = (bytes: Uint8Array, i: number): number => byteAt(bytes, i) | (byteAt(bytes, i + 1) << 8)

const be16 = (bytes: Uint8Array, i: number): number => (byteAt(bytes, i) << 8) | byteAt(bytes, i + 1)

const MP4_BRANDS = [
  "isom", "iso2", "iso3", "iso4", "iso5", "iso6", "iso7", "iso8", "iso9",
  "mp41", "mp42", "avc1", "dash", "M4V ",
]

/** The brands of a structurally valid ISO-BMFF `ftyp` box, or undefined. */
const ftypBrands = (bytes: Uint8Array): { major: string; all: string[] } | undefined => {
  if (bytes.length < 16 || ascii(bytes, 4, 8) !== "ftyp") return undefined
  const compact = be32(bytes, 0)
  let declared: number
  let header: number
  if (compact === 1) {
    if (bytes.length < 24) return undefined
    declared = be32(bytes, 8) * 2 ** 32 + be32(bytes, 12)
    header = 16
  } else if (compact === 0) {
    declared = bytes.length
    header = 8
  } else {
    declared = compact
    header = 8
  }
  if (declared < header + 8) return undefined
  const end = Math.min(declared, bytes.length)
  if (end < header + 8) return undefined
  const all: string[] = [ascii(bytes, header, header + 4)]
  for (let i = header + 8; i + 4 <= end; i += 4) all.push(ascii(bytes, i, i + 4))
  return { major: all[0] ?? "", all }
}

/** Whether the prefix holds a valid ISO-BMFF `ftyp` box, whatever its brand. */
export const looksLikeIsoBmff = (bytes: Uint8Array): boolean => ftypBrands(bytes) !== undefined

/** Whether the prefix is an ISO-BMFF file with an MP4 brand (the video path). */
export const looksLikeMp4 = (bytes: Uint8Array): boolean => {
  const brands = ftypBrands(bytes)
  if (brands === undefined) return false
  return brands.all.some((brand) => MP4_BRANDS.includes(brand))
}

const HTML_TAGS = [
  "<!DOCTYPE HTML", "<HTML", "<HEAD", "<SCRIPT", "<IFRAME", "<H1", "<DIV", "<FONT", "<TABLE",
  "<A", "<STYLE", "<TITLE", "<B", "<BODY", "<BR", "<P",
]

const trimLeadingSpace = (bytes: Uint8Array): Uint8Array => {
  let i = 0
  while (i < bytes.length && [0x20, 0x09, 0x0a, 0x0d, 0x0c].includes(byteAt(bytes, i))) i++
  return bytes.subarray(i)
}

const isHtml = (bytes: Uint8Array): boolean => {
  const head = trimLeadingSpace(bytes)
  const text = ascii(head, 0, 16).toUpperCase()
  return HTML_TAGS.some((tag) => {
    if (!text.startsWith(tag)) return false
    const next = text.charAt(tag.length)
    return next === " " || next === ">"
  })
}

/**
 * Sniff a content type from magic bytes. Covers the formats Buzz routes or
 * denies by name; anything else is `undefined` (served as an opaque download).
 */
export const sniff = (bytes: Uint8Array): Sniffed | undefined => {
  if (startsWith(bytes, [0xff, 0xd8, 0xff])) return { mime: "image/jpeg", ext: "jpg" }
  if (startsWith(bytes, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) return { mime: "image/png", ext: "png" }
  if (ascii(bytes, 0, 6) === "GIF87a" || ascii(bytes, 0, 6) === "GIF89a") return { mime: "image/gif", ext: "gif" }
  if (ascii(bytes, 0, 4) === "RIFF" && ascii(bytes, 8, 12) === "WEBP") return { mime: "image/webp", ext: "webp" }
  const brands = ftypBrands(bytes)
  if (brands !== undefined) {
    if (looksLikeMp4(bytes)) return { mime: "video/mp4", ext: "mp4" }
    if (brands.major === "qt  ") return { mime: "video/quicktime", ext: "mov" }
    if (brands.major === "M4A ") return { mime: "audio/m4a", ext: "m4a" }
    return { mime: "application/iso-bmff", ext: "bin" }
  }
  if (ascii(bytes, 0, 4) === "RIFF" && ascii(bytes, 8, 12) === "WAVE") return { mime: "audio/x-wav", ext: "wav" }
  if (ascii(bytes, 0, 3) === "ID3" || startsWith(bytes, [0xff, 0xfb]) || startsWith(bytes, [0xff, 0xf3]) || startsWith(bytes, [0xff, 0xf2])) {
    return { mime: "audio/mpeg", ext: "mp3" }
  }
  if (ascii(bytes, 0, 4) === "fLaC") return { mime: "audio/x-flac", ext: "flac" }
  if (ascii(bytes, 0, 4) === "OggS") return { mime: "audio/ogg", ext: "ogg" }
  if (startsWith(bytes, [0x1a, 0x45, 0xdf, 0xa3])) return { mime: "video/webm", ext: "webm" }
  if (ascii(bytes, 0, 4) === "%PDF") return { mime: "application/pdf", ext: "pdf" }
  if (startsWith(bytes, [0x50, 0x4b, 0x03, 0x04])) return { mime: "application/zip", ext: "zip" }
  if (startsWith(bytes, [0x1f, 0x8b, 0x08])) return { mime: "application/gzip", ext: "gz" }
  if (startsWith(bytes, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) return { mime: "application/x-7z-compressed", ext: "7z" }
  if (ascii(bytes, 0, 3) === "BZh") return { mime: "application/x-bzip2", ext: "bz2" }
  if (startsWith(bytes, [0x7f, 0x45, 0x4c, 0x46])) return { mime: "application/x-executable", ext: "elf" }
  if (ascii(bytes, 0, 2) === "MZ") return { mime: "application/vnd.microsoft.portable-executable", ext: "exe" }
  if (
    [0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe].includes(be32(bytes, 0)) &&
    bytes.length >= 4
  ) {
    return { mime: "application/x-mach-binary", ext: "macho" }
  }
  const head = trimLeadingSpace(bytes)
  if (ascii(head, 0, 5).toLowerCase() === "<?xml") return { mime: "text/xml", ext: "xml" }
  if (isHtml(bytes)) return { mime: "text/html", ext: "html" }
  return undefined
}

// =============================================================================
// Limits and policy
// =============================================================================

/** Buzz's per-type caps (`BUZZ_MAX_*_BYTES` defaults). */
export const BUZZ_LIMITS = {
  image: 50 * 1024 * 1024,
  gif: 10 * 1024 * 1024,
  video: 500 * 1024 * 1024,
  file: 100 * 1024 * 1024,
} as const

/** Largest body the Worker buffers by default; bounds DO memory (128 MiB). */
export const DEFAULT_MAX_UPLOAD_BYTES = 32 * 1024 * 1024

/** Active-content and native-executable types refused on the generic path. */
const BLOCKED_FILE_MIME_TYPES = new Set([
  "application/xhtml+xml",
  "image/svg+xml",
  "application/javascript",
  "text/javascript",
  "application/x-msdownload",
  "application/x-executable",
  "application/vnd.microsoft.portable-executable",
  "application/x-mach-binary",
  "application/x-sharedlib",
  "application/x-elf",
  "application/x-msi",
  "application/vnd.android.package-archive",
  "application/x-apple-diskimage",
])

const IMAGE_MIMES = new Set(["image/jpeg", "image/png", "image/gif", "image/webp"])

/** Whether a stored blob renders inline (images and video) or downloads. */
export const serveInline = (mime: string): boolean => mime.startsWith("image/") || mime.startsWith("video/")

/** Whether a path-segment extension is a safe token (1-8 lowercase alphanumerics). */
export const isSafeExt = (ext: string): boolean => /^[a-z0-9]{1,8}$/.test(ext)

const tooLarge = (): MediaError => new MediaError(413, "file too large")

/**
 * Validate the generic-file path. Recognised image, video and audio must use
 * their own validators (or are refused), executables and active content are
 * denied, and anything without a signature is an opaque `octet-stream`.
 */
export const validateFileContent = (bytes: Uint8Array, maxBytes: number): Sniffed => {
  if (bytes.length > Math.min(maxBytes, BUZZ_LIMITS.file)) throw tooLarge()
  if (looksLikeIsoBmff(bytes)) throw disallowed(sniff(bytes)?.mime ?? "application/iso-bmff")
  const kind = sniff(bytes)
  if (kind === undefined) return { mime: "application/octet-stream", ext: "bin" }
  if (kind.mime.startsWith("image/") || kind.mime.startsWith("video/") || kind.mime.startsWith("audio/")) {
    throw disallowed(kind.mime)
  }
  if (BLOCKED_FILE_MIME_TYPES.has(kind.mime)) throw disallowed(kind.mime)
  return kind
}

// =============================================================================
// Images
// =============================================================================

/** Pixel ceiling before decode (25 megapixels). */
const MAX_PIXELS = 25_000_000

/**
 * Validate the image path: allowed raster type, per-type size cap, metadata-free
 * container, and pixel count. Returns the sniffed type and `WxH` dimensions.
 */
export const validateImage = (
  bytes: Uint8Array,
  kind: Sniffed,
  maxBytes: number
): { sniffed: Sniffed; dim: string } => {
  if (!IMAGE_MIMES.has(kind.mime)) throw disallowed(kind.mime)
  const cap = Math.min(maxBytes, kind.mime === "image/gif" ? BUZZ_LIMITS.gif : BUZZ_LIMITS.image)
  if (bytes.length > cap) throw tooLarge()
  switch (kind.mime) {
    case "image/jpeg":
      validateJpeg(bytes)
      break
    case "image/png":
      validatePng(bytes)
      break
    case "image/webp":
      validateWebp(bytes)
      break
    default:
      validateGif(bytes)
  }
  const size = imageSize(bytes, kind.mime)
  if (size === undefined) throw invalidImage()
  if (size.width * size.height > MAX_PIXELS) throw new MediaError(413, "image dimensions too large")
  return { sniffed: kind, dim: `${size.width}x${size.height}` }
}

const imageSize = (bytes: Uint8Array, mime: string): { width: number; height: number } | undefined => {
  if (mime === "image/png") {
    if (bytes.length < 24) return undefined
    return { width: be32(bytes, 16), height: be32(bytes, 20) }
  }
  if (mime === "image/gif") {
    if (bytes.length < 10) return undefined
    return { width: le16(bytes, 6), height: le16(bytes, 8) }
  }
  if (mime === "image/jpeg") {
    let i = 2
    while (i + 9 < bytes.length) {
      if (byteAt(bytes, i) !== 0xff) return undefined
      const marker = byteAt(bytes, i + 1)
      if (marker === 0xff) {
        i++
        continue
      }
      if (marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc) {
        return { height: be16(bytes, i + 5), width: be16(bytes, i + 7) }
      }
      i += 2 + be16(bytes, i + 2)
    }
    return undefined
  }
  // WebP: the first chunk after the RIFF header carries the canvas size.
  const fourcc = ascii(bytes, 12, 16)
  if (fourcc === "VP8X" && bytes.length >= 30) {
    const w = byteAt(bytes, 24) | (byteAt(bytes, 25) << 8) | (byteAt(bytes, 26) << 16)
    const h = byteAt(bytes, 27) | (byteAt(bytes, 28) << 8) | (byteAt(bytes, 29) << 16)
    return { width: w + 1, height: h + 1 }
  }
  if (fourcc === "VP8L" && bytes.length >= 25 && byteAt(bytes, 20) === 0x2f) {
    const bits = le32(bytes, 21)
    return { width: (bits & 0x3fff) + 1, height: ((bits >>> 14) & 0x3fff) + 1 }
  }
  if (fourcc === "VP8 " && bytes.length >= 30 && startsWith(bytes, [0x9d, 0x01, 0x2a], 23)) {
    return { width: le16(bytes, 26) & 0x3fff, height: le16(bytes, 28) & 0x3fff }
  }
  return undefined
}

/** JPEG: only canonical JFIF/Adobe colour headers; no EXIF, XMP, comments or trailing bytes. */
const validateJpeg = (bytes: Uint8Array): void => {
  if (!startsWith(bytes, [0xff, 0xd8])) throw invalidImage()
  let i = 2
  let inScan = false
  while (i < bytes.length) {
    if (byteAt(bytes, i) !== 0xff) {
      if (inScan) {
        i++
        continue
      }
      throw invalidImage()
    }
    while (i < bytes.length && byteAt(bytes, i) === 0xff) i++
    if (i >= bytes.length) throw invalidImage()
    const marker = byteAt(bytes, i)
    i++
    if (inScan && marker === 0x00) continue
    if ((marker >= 0xd0 && marker <= 0xd7) || marker === 0x01) continue
    if (marker === 0xd9) {
      if (i === bytes.length) return
      throw metadataForbidden()
    }
    if (marker === 0xd8) throw invalidImage()
    if (i + 2 > bytes.length) throw invalidImage()
    const len = be16(bytes, i)
    if (len < 2) throw invalidImage()
    const end = i + len
    if (end > bytes.length) throw invalidImage()
    if (marker === 0xe0) {
      const payload = bytes.subarray(i + 2, end)
      const canonical =
        payload.length >= 14 &&
        ascii(payload, 0, 5) === "JFIF\0" &&
        payload.length === 14 + 3 * byteAt(payload, 12) * byteAt(payload, 13)
      if (!canonical) throw metadataForbidden()
    } else if (marker === 0xee) {
      const payload = bytes.subarray(i + 2, end)
      if (payload.length !== 12 || ascii(payload, 0, 5) !== "Adobe") throw metadataForbidden()
    } else if ((marker >= 0xe1 && marker <= 0xed) || marker === 0xef || marker === 0xfe) {
      throw metadataForbidden()
    }
    i = end
    inScan = marker === 0xda
  }
  throw invalidImage()
}

const PNG_SNAPSHOT_KEYWORDS = ["buzz_agent_snapshot", "buzz_team_snapshot"]

const isSnapshotTextChunk = (payload: Uint8Array): boolean =>
  PNG_SNAPSHOT_KEYWORDS.some(
    (kw) => payload.length > kw.length && ascii(payload, 0, kw.length) === kw && byteAt(payload, kw.length) === 0
  )

const PNG_RENDERING_CHUNKS = new Set([
  "cHRM", "gAMA", "sBIT", "sRGB", "bKGD", "hIST", "tRNS", "sPLT", "acTL", "fcTL", "fdAT",
])

/** PNG: critical chunks and rendering chunks only, plus one Buzz snapshot tEXt. */
const validatePng = (bytes: Uint8Array): void => {
  if (!startsWith(bytes, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) throw invalidImage()
  let i = 8
  let sawIend = false
  let sawSnapshot = false
  while (i < bytes.length) {
    if (i + 12 > bytes.length) throw invalidImage()
    const len = be32(bytes, i)
    const kind = ascii(bytes, i + 4, i + 8)
    const end = i + 12 + len
    if (end > bytes.length) throw invalidImage()
    if (kind === "tEXt") {
      if (sawSnapshot || !isSnapshotTextChunk(bytes.subarray(i + 8, end - 4))) throw metadataForbidden()
      sawSnapshot = true
      i = end
      continue
    }
    if (["eXIf", "zTXt", "iTXt", "iCCP"].includes(kind)) throw metadataForbidden()
    const ancillary = (kind.charCodeAt(0) & 0x20) !== 0
    if (ancillary && !PNG_RENDERING_CHUNKS.has(kind)) throw metadataForbidden()
    i = end
    if (kind === "IEND") {
      sawIend = true
      break
    }
  }
  if (!sawIend || i !== bytes.length) throw metadataForbidden()
}

const validateWebpFrame = (payload: Uint8Array): void => {
  if (payload.length < 16) throw invalidImage()
  let i = 16
  let sawAlpha = false
  let sawImage = false
  while (i < payload.length) {
    if (i + 8 > payload.length) throw invalidImage()
    const kind = ascii(payload, i, i + 4)
    const len = le32(payload, i + 4)
    const next = i + 8 + len + (len & 1)
    if (next > payload.length) throw invalidImage()
    i = next
    if (kind === "ALPH" && !sawAlpha && !sawImage) sawAlpha = true
    else if (kind === "VP8 " && !sawImage) sawImage = true
    else if (kind === "VP8L" && !sawAlpha && !sawImage) sawImage = true
    else if (kind === "ALPH" || kind === "VP8 " || kind === "VP8L") throw invalidImage()
    else throw metadataForbidden()
  }
  if (!sawImage) throw invalidImage()
}

/** WebP: image, alpha and animation chunks only; no ICC, EXIF or XMP. */
const validateWebp = (bytes: Uint8Array): void => {
  if (bytes.length < 12 || ascii(bytes, 0, 4) !== "RIFF" || ascii(bytes, 8, 12) !== "WEBP") throw invalidImage()
  if (le32(bytes, 4) + 8 !== bytes.length) throw metadataForbidden()
  let i = 12
  while (i < bytes.length) {
    if (i + 8 > bytes.length) throw invalidImage()
    const kind = ascii(bytes, i, i + 4)
    const len = le32(bytes, i + 4)
    const start = i + 8
    const next = start + len + (len & 1)
    if (next > bytes.length) throw invalidImage()
    i = next
    if (!["VP8 ", "VP8L", "VP8X", "ALPH", "ANIM", "ANMF"].includes(kind)) throw metadataForbidden()
    if (kind === "VP8X") {
      if ((byteAt(bytes, start) & (0x20 | 0x08 | 0x04)) !== 0) throw metadataForbidden()
    } else if (kind === "ANMF") {
      validateWebpFrame(bytes.subarray(start, start + len))
    }
  }
}

/** GIF: only graphic-control and looping extensions; no comments or app data. */
const validateGif = (bytes: Uint8Array): void => {
  const sig = ascii(bytes, 0, 6)
  if ((sig !== "GIF87a" && sig !== "GIF89a") || bytes.length < 13) throw invalidImage()

  const skipSubBlocks = (at: number): number => {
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
      if ((imagePacked & 0x80) !== 0) {
        i += 3 << ((imagePacked & 0x07) + 1)
        if (i > bytes.length) throw invalidImage()
      }
      i += 1
      if (i > bytes.length) throw invalidImage()
      i = skipSubBlocks(i)
    } else if (block === 0x21) {
      const label = byteAt(bytes, i + 1)
      i += 2
      if (label === 0xf9) {
        if (byteAt(bytes, i) !== 4 || i + 6 > bytes.length || byteAt(bytes, i + 5) !== 0) throw invalidImage()
        i += 6
      } else if (label === 0xff) {
        if (byteAt(bytes, i) !== 11 || i + 12 > bytes.length) throw invalidImage()
        const app = ascii(bytes, i + 1, i + 12)
        if (app !== "NETSCAPE2.0" && app !== "ANIMEXTS1.0") throw metadataForbidden()
        i += 12
        if (byteAt(bytes, i) !== 3 || byteAt(bytes, i + 1) !== 1 || byteAt(bytes, i + 4) !== 0) {
          throw metadataForbidden()
        }
        i += 5
      } else {
        throw metadataForbidden()
      }
    } else if (block === 0x3b) {
      if (i + 1 === bytes.length) return
      throw metadataForbidden()
    } else {
      throw invalidImage()
    }
  }
}

// =============================================================================
// Video (MP4)
// =============================================================================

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
