/**
 * EXIF orientation (tag 0x0112): how a viewer must rotate or mirror the stored
 * pixels to show the photo upright. 1 is upright; 2..8 are the mirrored and
 * rotated variants. Stripping EXIF from a photo whose orientation is not 1
 * would show it sideways, so `strip` asks for a re-encode instead
 * (`needs-reencode`, ./canvas.ts).
 */
import { MediaError } from "../errors.js"
import { sanitizeGif } from "./gif.js"
import { sanitizeJpeg, type SanitizedImage } from "./jpeg.js"
import { sanitizePng } from "./png.js"
import { sanitizeWebp } from "./webp.js"

const READERS: Record<string, (bytes: Uint8Array, mode: "keep-gps") => SanitizedImage> = {
  "image/jpeg": sanitizeJpeg,
  "image/png": sanitizePng,
  "image/webp": sanitizeWebp,
  "image/gif": sanitizeGif,
}

/** The EXIF orientation of an image (1..8): 1 when it has none, is not an image, or does not parse. */
export const readOrientation = (bytes: Uint8Array, mime: string): number => {
  const read = READERS[mime]
  if (read === undefined) return 1
  try {
    return read(bytes, "keep-gps").orientation
  } catch (error) {
    if (error instanceof MediaError) return 1
    throw error
  }
}

/** Whether a viewer must rotate or mirror the pixels to show them upright. */
export const needsRotation = (orientation: number): boolean => orientation >= 2 && orientation <= 8
