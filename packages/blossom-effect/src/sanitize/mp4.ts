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
 *   A timed metadata track (Apple `mebx`, GPMF, `camm`: it can be a GPS log)
 *   becomes `free` and its samples in `mdat` are zeroed, so no coordinate
 *   survives as orphaned bytes. The other tracks' samples do not move.
 *   An `hdlr` name holding a coordinate is zeroed; the box stays.
 *   Fragmented video (`moof`, `mfra`, `sidx`, `styp`) is refused, not cut to its first fragment.
 * - `keep-gps`: the input, unchanged, once it validates.
 *
 * Structural problems (not fast-start, wrong codec, extra or metadata tracks,
 * malformed boxes) are not fixed: they throw the validator's MediaError.
 */
import { invalidVideo } from "../errors.js"
import type { MetadataMode } from "../metadata.js"
import { be32 } from "../validate/bytes.js"
import { type Box, child, type Finding, readBoxes, scanMetadata, validateMp4 } from "../validate/mp4.js"
import { blankXmpLocation, xmpHasLocation } from "./xmp.js"

const FREE = [0x66, 0x72, 0x65, 0x65]

const free = (out: Uint8Array, finding: Finding): void => {
  out.set(FREE, finding.box.offset + 4)
  out.fill(0, finding.box.start, finding.box.end)
}

/**
 * The byte ranges of a track's samples: chunk offsets (`stco` / `co64`),
 * samples per chunk (`stsc`) and sample sizes (`stsz`). A table that is
 * missing, unreadable or points outside the file throws: a track whose
 * samples cannot be found is not stripped by guesswork.
 */
export const sampleRanges = (bytes: Uint8Array, trak: Box): Array<readonly [number, number]> => {
  const mdia = child(bytes, trak, "mdia")
  const minf = mdia && child(bytes, mdia, "minf")
  const stbl = minf && child(bytes, minf, "stbl")
  if (stbl === undefined) throw invalidVideo()
  const boxes = readBoxes(bytes, stbl.start, stbl.end)
  const find = (kind: string): Box | undefined => boxes.find((b) => b.kind === kind)
  const stsz = find("stsz")
  const stsc = find("stsc")
  const stco = find("stco")
  const co64 = find("co64")
  const chunks = stco ?? co64
  if (stsz === undefined || stsc === undefined || chunks === undefined) throw invalidVideo()
  const need = (box: Box, at: number, len: number): void => {
    if (at < box.start || at + len > box.end) throw invalidVideo()
  }

  need(stsz, stsz.start, 12)
  const fixedSize = be32(bytes, stsz.start + 4)
  const sampleCount = be32(bytes, stsz.start + 8)
  if (fixedSize === 0) need(stsz, stsz.start + 12, sampleCount * 4)
  const sizeOf = (i: number): number => (fixedSize !== 0 ? fixedSize : be32(bytes, stsz.start + 12 + i * 4))

  need(chunks, chunks.start, 8)
  const chunkCount = be32(bytes, chunks.start + 4)
  const wide = chunks.kind === "co64"
  need(chunks, chunks.start + 8, chunkCount * (wide ? 8 : 4))
  const chunkOffset = (i: number): number =>
    wide ? be32(bytes, chunks.start + 8 + i * 8) * 2 ** 32 + be32(bytes, chunks.start + 12 + i * 8) : be32(bytes, chunks.start + 8 + i * 4)

  need(stsc, stsc.start, 8)
  const runs = be32(bytes, stsc.start + 4)
  need(stsc, stsc.start + 8, runs * 12)
  const firstChunk = (r: number): number => be32(bytes, stsc.start + 8 + r * 12)
  // `first_chunk` (1-based) must rise strictly: one cursor then walks the runs alongside the chunks.
  for (let r = 0, prev = 0; r < runs; r++) {
    const first = firstChunk(r)
    if (first <= prev) throw invalidVideo()
    prev = first
  }

  // Linear in the tables: chunks, runs and (with a size table) samples are each visited once;
  // a fixed sample size is multiplied, not summed sample by sample.
  const ranges: Array<readonly [number, number]> = []
  let sample = 0
  let run = -1
  let perChunk = 0
  for (let c = 0; c < chunkCount && sample < sampleCount; c++) {
    while (run + 1 < runs && firstChunk(run + 1) <= c + 1) {
      run++
      perChunk = be32(bytes, stsc.start + 12 + run * 12)
    }
    const take = Math.min(perChunk, sampleCount - sample)
    let len = 0
    if (fixedSize !== 0) len = take * fixedSize
    else for (let k = 0; k < take; k++) len += sizeOf(sample + k)
    sample += take
    const at = chunkOffset(c)
    if (at + len > bytes.length) throw invalidVideo()
    ranges.push([at, at + len])
  }
  return ranges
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
  // Tracks last: zeroing a whole `trak` after its inner findings leaves no stray `free` header inside it.
  const tracks = findings.filter((f) => f.box.kind === "trak")
  for (const finding of findings.filter((f) => f.box.kind !== "trak")) {
    const blank = finding.blank
    if (mode === "keep" && blank !== undefined) {
      out.fill(0, blank.start, blank.end)
      continue
    }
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
  for (const finding of tracks) {
    for (const [from, to] of sampleRanges(bytes, finding.box)) out.fill(0, from, to)
    free(out, finding)
  }
  validateMp4(out, Number.MAX_SAFE_INTEGER, mode)
  return out
}
