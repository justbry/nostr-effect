import { invalidImage, locationForbidden, metadataForbidden } from "../errors.js"
import type { MetadataMode } from "../metadata.js"
import { blockHasLocation } from "../sanitize/exif.js"
import { assembleExt, extChunk, extValid, hidesMetadata, segmentBlock, type ExtChunk } from "../sanitize/jpeg.js"
import { xmpHasLocation } from "../sanitize/xmp.js"
import { ascii, be16, byteAt, startsWith } from "./bytes.js"

/**
 * JPEG. `strip`: only canonical JFIF/Adobe colour headers; no EXIF, XMP,
 * comments or trailing bytes. `keep` and `keep-gps`: any APPn and COM segment
 * (still length-checked); `keep` refuses location in EXIF, XMP, extended XMP
 * and Photoshop/IPTC segments, and refuses (metadata forbidden) a malformed
 * one or an unrecognised segment that carries an EXIF/XMP signature. Bytes after EOI are refused in every mode.
 */
export const validateJpeg = (bytes: Uint8Array, mode: MetadataMode = "strip"): void => {
  if (!startsWith(bytes, [0xff, 0xd8])) throw invalidImage()
  const ext: ExtChunk[] = []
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
      if (i === bytes.length) {
        if (ext.length > 0) checkExtendedXmp(bytes, ext)
        return
      }
      throw metadataForbidden()
    }
    if (marker === 0xd8) throw invalidImage()
    if (i + 2 > bytes.length) throw invalidImage()
    const len = be16(bytes, i)
    if (len < 2) throw invalidImage()
    const end = i + len
    if (end > bytes.length) throw invalidImage()
    if (mode !== "strip") {
      if (mode === "keep" && ((marker >= 0xe0 && marker <= 0xef) || marker === 0xfe)) {
        const block = segmentBlock(marker, bytes.subarray(i + 2, end))
        if (block === "ext") {
          const chunk = extChunk(bytes, i + 2, end)
          if (chunk === undefined) throw metadataForbidden()
          ext.push(chunk)
        } else if (typeof block === "object") {
          if (blockHasLocation(block.kind, bytes.subarray(i + 2 + block.at, end))) throw locationForbidden()
        } else if (hidesMetadata(bytes.subarray(i + 2, end))) {
          throw metadataForbidden()
        }
      }
    } else if (marker === 0xe0) {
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

/** Extended XMP spans segments: reassemble each packet, then look for location. */
const checkExtendedXmp = (bytes: Uint8Array, chunks: ReadonlyArray<ExtChunk>): void => {
  if (!extValid(chunks)) throw metadataForbidden()
  for (const packet of assembleExt(bytes, chunks).values()) if (xmpHasLocation(packet)) throw locationForbidden()
}
