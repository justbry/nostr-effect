/**
 * The MP4 sanitizer (stage 4): make a video pass `validateMp4(.., mode)`
 * without moving a byte.
 *
 * A refused box is overwritten in place by a `free` box of the same total
 * size: the size field (and a 64-bit largesize header) stays, the type
 * becomes `free` and the payload is zeroed. Nothing moves, so no `stco` /
 * `co64` chunk offset changes and the media stays playable. An XMP packet
 * under `keep` is blanked in place instead (../sanitize/xmp.ts), keeping its
 * other properties.
 *
 * - `strip`: every box the strip validator refuses for metadata becomes `free`.
 * - `keep`: `©xyz`, `loci`, Apple location items, unknown `uuid` boxes,
 *   unknown structural boxes, `udta` / `meta` children outside the keep
 *   allowlist and any `meta` with a non-`mdta` key become `free`; XMP loses its location properties.
 * - `keep-gps`: the input, unchanged, once it validates.
 *
 * Structural problems (not fast-start, wrong codec, extra or metadata tracks,
 * malformed boxes) are not fixed: they throw the validator's MediaError.
 */
import type { MetadataMode } from "../metadata.js"
import { type Finding, scanMetadata, validateMp4 } from "../validate/mp4.js"
import { blankXmpLocation, xmpHasLocation } from "./xmp.js"

const FREE = [0x66, 0x72, 0x65, 0x65]

const free = (out: Uint8Array, finding: Finding): void => {
  out.set(FREE, finding.box.offset + 4)
  out.fill(0, finding.box.start, finding.box.end)
}

export const sanitizeMp4 = (bytes: Uint8Array, mode: MetadataMode): Uint8Array => {
  if (mode === "keep-gps") {
    validateMp4(bytes, Number.MAX_SAFE_INTEGER, mode)
    return bytes
  }
  const findings: Finding[] = []
  scanMetadata(bytes, mode, (finding) => findings.push(finding))
  if (findings.length === 0) {
    validateMp4(bytes, Number.MAX_SAFE_INTEGER, mode)
    return bytes
  }
  const out = bytes.slice()
  for (const finding of findings) {
    const xmp = finding.xmp
    if (mode === "keep" && xmp !== undefined) {
      const blanked = blankXmpLocation(out.subarray(xmp.start, xmp.end))
      if (!xmpHasLocation(blanked)) {
        out.set(blanked, xmp.start)
        continue
      }
    }
    free(out, finding)
  }
  validateMp4(out, Number.MAX_SAFE_INTEGER, mode)
  return out
}
