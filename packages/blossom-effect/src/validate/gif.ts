import { invalidImage, locationForbidden, metadataForbidden } from "../errors.js"
import type { MetadataMode } from "../metadata.js"
import { GIF_KEEP_APPS, GIF_XMP_APP, gifTextHasLocation, gifXmpHasLocation } from "../sanitize/gif.js"
import { ascii, byteAt } from "./bytes.js"

/**
 * GIF. `strip`: only graphic-control and looping extensions; no comments or
 * app data. `keep-gps`: comment, plain-text and any application extension
 * too (still walked block by block). `keep`: comment, plain-text, looping and
 * XMP extensions only; it refuses location in the XMP extension and a
 * comment or plain text that names a place, and any other application
 * extension (metadata forbidden). Unknown extensions and bytes after the trailer
 * are refused in every mode.
 */
export const validateGif = (bytes: Uint8Array, mode: MetadataMode = "strip"): void => {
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
      } else if (mode !== "strip" && label === 0xff) {
        if (byteAt(bytes, i) !== 11 || i + 12 > bytes.length) throw invalidImage()
        const app = ascii(bytes, i + 1, i + 12)
        const data = i + 12
        i = skipSubBlocks(data)
        if (mode === "keep" && !GIF_KEEP_APPS.has(app)) throw metadataForbidden()
        if (mode === "keep" && app === GIF_XMP_APP && gifXmpHasLocation(bytes, data, i)) throw locationForbidden()
      } else if (mode !== "strip" && (label === 0xfe || label === 0x01)) {
        const data = i
        i = skipSubBlocks(i)
        if (mode === "keep" && gifTextHasLocation(bytes, data, i)) throw locationForbidden()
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
