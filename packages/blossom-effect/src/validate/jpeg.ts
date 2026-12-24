import { invalidImage, metadataForbidden } from "../errors.js"
import { ascii, be16, byteAt, startsWith } from "./bytes.js"

/** JPEG: only canonical JFIF/Adobe colour headers; no EXIF, XMP, comments or trailing bytes. */
export const validateJpeg = (bytes: Uint8Array): void => {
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
