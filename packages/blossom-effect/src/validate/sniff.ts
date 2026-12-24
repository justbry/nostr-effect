/**
 * Magic-byte sniffing: the request `Content-Type` is never trusted.
 */
import { ascii, be32, byteAt, startsWith } from "./bytes.js"

/** A sniffed content type and the file extension it is stored under. */
export interface Sniffed {
  readonly mime: string
  readonly ext: string
}

const MP4_BRANDS = [
  "isom", "iso2", "iso3", "iso4", "iso5", "iso6", "iso7", "iso8", "iso9",
  "mp41", "mp42", "avc1", "dash", "M4V ",
]

/** The brands of a structurally valid ISO-BMFF `ftyp` box, or undefined. */
export const ftypBrands = (bytes: Uint8Array): { major: string; all: string[] } | undefined => {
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
