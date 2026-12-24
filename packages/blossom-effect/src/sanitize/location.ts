/**
 * Location blanking for a browser (owner decision 2026-12-24: GPS stripped by
 * default, everything else kept). The `keep` sanitizer for JPEG, PNG and WebP
 * behind one plain function, with no Effect, no crypto and no host API: only
 * Uint8Array, DataView and TextDecoder, so a site editor can call it before it
 * names a picture by the hash of its bytes.
 *
 * - Location goes: the EXIF GPS IFD and every tag off the EXIF allow-list,
 *   XMP properties off the XMP allow-list (extended XMP too), IPTC datasets
 *   and Photoshop resources off theirs, and an embedded thumbnail's own
 *   metadata when it is not clean. Bytes after the image's end (a Motion
 *   Photo's video) go too.
 * - What the allow-lists name stays: camera, dates, exposure, lens,
 *   software, author, colour profile, orientation. EXIF, IPTC and Photoshop
 *   blocks are rebuilt from what they keep (MakerNote and everything else
 *   off the list goes); XMP properties off the list are blanked in place. Metadata outside the allow-list (vendor APPn
 *   segments, MPF, C2PA/JUMBF, unknown PNG and WebP chunks, compressed PNG
 *   text) goes whole: it cannot be checked for location.
 * - The result is checked: it must pass the relay's own `keep` validator.
 *   A block that cannot be cleaned is dropped whole, never half-cleaned.
 *
 * `removed` lists what went (./../inspect), for "Removed: GPS position".
 * A file with nothing to remove comes back as the same Uint8Array.
 */
import { MediaError } from "../errors.js"
import { inspect, reportOf, type MetadataItem } from "../inspect/index.js"
import { validateJpeg } from "../validate/jpeg.js"
import { validatePng } from "../validate/png.js"
import { sniff } from "../validate/sniff.js"
import { validateWebp } from "../validate/webp.js"
import { sanitizeJpeg } from "./jpeg.js"
import { sanitizePng } from "./png.js"
import { sanitizeWebp } from "./webp.js"

export type { MetadataItem } from "../inspect/index.js"

/** The types `blankLocation` reads. */
export type LocationMime = "image/jpeg" | "image/png" | "image/webp"

export type BlankLocationResult =
  | {
      readonly ok: true
      /** The cleaned file; the input itself when nothing was removed. */
      readonly bytes: Uint8Array
      readonly mime: LocationMime
      /** What was removed (empty when nothing was). */
      readonly removed: ReadonlyArray<MetadataItem>
    }
  | {
      readonly ok: false
      /**
       * `unsupported-type`: not JPEG, PNG or WebP. `type-mismatch`: the bytes
       * are another of the three than `mime` says. `invalid-image`: the file
       * is malformed. `location-remains`: cleaning left location behind (a
       * defect: report it).
       */
      readonly reason: "unsupported-type" | "type-mismatch" | "invalid-image" | "location-remains"
      readonly message: string
    }

const FORMATS: Record<LocationMime, readonly [(b: Uint8Array) => Uint8Array, (b: Uint8Array) => void]> = {
  "image/jpeg": [(b) => sanitizeJpeg(b, "keep").bytes, (b) => validateJpeg(b, "keep")],
  "image/png": [(b) => sanitizePng(b, "keep").bytes, (b) => validatePng(b, "keep")],
  "image/webp": [(b) => sanitizeWebp(b, "keep").bytes, (b) => validateWebp(b, "keep")],
}

const isLocationMime = (mime: string): mime is LocationMime => mime in FORMATS

/**
 * Remove location from a JPEG, PNG or WebP, keeping the rest of its metadata.
 * `mime`, when given, must agree with the bytes (they are sniffed either way).
 * An ArrayBuffer is read as its bytes; any other input is `invalid-image`.
 * Every refusal is `ok: false`; only a defect (an error that is not a
 * MediaError) is thrown.
 */
export const blankLocation = (input: Uint8Array | ArrayBuffer, mime?: string): BlankLocationResult => {
  // A plain-JS caller can pass anything: only bytes are read, never thrown on.
  const bytes = input instanceof Uint8Array ? input : input instanceof ArrayBuffer ? new Uint8Array(input) : undefined
  if (bytes === undefined) return { ok: false, reason: "invalid-image", message: "not a Uint8Array or ArrayBuffer" }
  const sniffed = sniff(bytes.subarray(0, 4096))?.mime ?? "application/octet-stream"
  if (!isLocationMime(sniffed)) return { ok: false, reason: "unsupported-type", message: `not a JPEG, PNG or WebP (${sniffed})` }
  if (mime !== undefined && mime !== sniffed) return { ok: false, reason: "type-mismatch", message: `the bytes are ${sniffed}, not ${mime}` }
  const [clean, check] = FORMATS[sniffed]
  let out: Uint8Array
  try {
    out = clean(bytes)
  } catch (error) {
    if (error instanceof MediaError) return { ok: false, reason: "invalid-image", message: error.message }
    throw error
  }
  try {
    check(out)
  } catch (error) {
    if (!(error instanceof MediaError)) throw error
    return error.status === 422 && /location|metadata/.test(error.message)
      ? { ok: false, reason: "location-remains", message: error.message }
      : { ok: false, reason: "invalid-image", message: error.message }
  }
  if (out.length === bytes.length && out.every((v, k) => v === bytes[k])) return { ok: true, bytes, mime: sniffed, removed: [] }
  return { ok: true, bytes: out, mime: sniffed, removed: reportOf(inspect(bytes), inspect(out)).removed }
}
