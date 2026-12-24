/**
 * Inspect a file's metadata (stage 4e): what an upload screen shows before
 * upload, and what the sanitizer's report compares.
 *
 * `inspect(bytes)` lists every piece of metadata it can find in a JPEG, PNG,
 * WebP, GIF, TIFF / DNG or MP4 / QuickTime file: camera, dates, software,
 * author, colour profile, thumbnails and location (EXIF GPS, XMP and IPTC
 * place names, MP4 location atoms and keys, any text value that is an ISO
 * 6709 coordinate in an MP4), plus the timed metadata tracks a video carries. It never
 * throws and never changes the bytes; what it cannot read is an item too
 * (`Unreadable ...`), and some of those count as location, as the relay
 * counts them (an XMP packet in an unreadable encoding, compressed PNG
 * metadata).
 *
 * `stripReport(before, after)` is what a sanitize removed and what it kept:
 * the items of `inspect(before)` missing from `inspect(after)`, and those of
 * `inspect(after)`.
 *
 * Reading is bounded like the sanitizer: at most 500 items, nesting depth 4,
 * 16 IFDs per TIFF, and 4x the input in bytes across nested blocks.
 */
import { looksLikeIsoBmff, sniff } from "../validate/sniff.js"
import { walkers } from "./formats.js"
import { add, type MetadataItem, newCtx } from "./items.js"

export type { MetadataCategory, MetadataItem } from "./items.js"

export interface Inspection {
  /** The type the bytes sniff as (`application/octet-stream` when unknown). */
  readonly mime: string
  readonly items: ReadonlyArray<MetadataItem>
  /**
   * Whether the file carries location as the relay's `keep` check counts it:
   * any item of category `location` (listed or past the 500-item cap), or a
   * `timed-metadata` track (a video track outside the kept handlers, which
   * can log location over time). For images that includes metadata outside
   * the `keep` allow-list ("Metadata that may hold location (not checked)"),
   * a block the relay's check cannot read, and location the relay's check
   * finds that this reader cannot name (MPF and bytes after the image are
   * not location: every mode drops them).
   */
  readonly hasLocation: boolean
}

/** What a sanitize removed and what the result still carries. */
export interface StripReport {
  readonly removed: ReadonlyArray<MetadataItem>
  readonly kept: ReadonlyArray<MetadataItem>
}

const isTiff = (b: Uint8Array): boolean =>
  b.length >= 8 && ((b[0] === 0x49 && b[1] === 0x49 && b[2] === 0x2a && b[3] === 0x00) || (b[0] === 0x4d && b[1] === 0x4d && b[2] === 0x00 && b[3] === 0x2a))

/** The walker's type for `bytes`: ISO-BMFF (MP4, QuickTime) and TIFF / DNG are not in sniff's image list. */
const typeOf = (bytes: Uint8Array): { mime: string; walker: string | undefined } => {
  const head = bytes.subarray(0, 4096)
  if (isTiff(bytes)) return { mime: "image/tiff", walker: "image/tiff" }
  if (looksLikeIsoBmff(head)) return { mime: sniff(head)?.mime ?? "video/mp4", walker: "video/mp4" }
  const mime = sniff(bytes)?.mime ?? "application/octet-stream"
  return { mime, walker: mime in walkers ? mime : undefined }
}

export const inspect = (bytes: Uint8Array): Inspection => {
  const { mime, walker } = typeOf(bytes)
  // ISO 6709 coordinates in arbitrary text are location in MP4 only, as the relay checks them.
  const ctx = newCtx(bytes.length, walker === "video/mp4")
  const walk = walker === undefined ? undefined : walkers[walker]
  if (walk !== undefined) {
    try {
      walk(ctx, bytes)
    } catch {
      add(ctx, "other", mime, "Unreadable metadata")
    }
  }
  if (ctx.dropped > 0) ctx.items.push({ category: "other", source: mime, label: "More metadata not listed", value: `${ctx.dropped} items` })
  return { mime, items: ctx.items, hasLocation: ctx.location }
}

const keyOf = (i: MetadataItem): string => `${i.category}\u0000${i.source}\u0000${i.label}\u0000${i.value ?? ""}`

/** The items of `before` that `after` no longer carries (a multiset difference), and `after`'s items. */
export const reportOf = (before: Inspection, after: Inspection): StripReport => {
  const left = new Map<string, number>()
  for (const i of after.items) left.set(keyOf(i), (left.get(keyOf(i)) ?? 0) + 1)
  const removed: MetadataItem[] = []
  for (const i of before.items) {
    const n = left.get(keyOf(i)) ?? 0
    if (n > 0) left.set(keyOf(i), n - 1)
    else removed.push(i)
  }
  return { removed, kept: after.items }
}

/** What sanitizing `before` into `after` removed and kept. */
export const stripReport = (before: Uint8Array, after: Uint8Array): StripReport => reportOf(inspect(before), inspect(after))
