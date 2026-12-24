/**
 * What `inspect` reports (stage 4e): one item per piece of metadata a file
 * carries, for an upload screen to show before upload and for the sanitizer's
 * report of what it removed and kept.
 */
import { ISO6709 } from "../validate/mp4.js"

/**
 * What a piece of metadata is about. `location` is where the file was made
 * (GPS, place names, a coordinate in any text); `timed-metadata` is a video
 * track of samples (Apple `mebx`, GoPro GPMF, `camm`) that can log location
 * over time; `other` is anything else this reader names but does not judge.
 */
export type MetadataCategory =
  | "location"
  | "camera"
  | "date"
  | "software"
  | "author"
  | "description"
  | "colour-profile"
  | "orientation"
  | "thumbnail"
  | "maker-note"
  | "timed-metadata"
  | "other"

export interface MetadataItem {
  readonly category: MetadataCategory
  /** Where it sits: `EXIF`, `EXIF GPS`, `XMP`, `IPTC`, `PNG text`, `MP4 udta`, `MP4 keys`, ... */
  readonly source: string
  /** What it is, for a person: `Camera make`, `GPS position`. */
  readonly label: string
  /** A short preview of the value, when it is text or a number. */
  readonly value?: string
}

/** Most items one call reports; past it, one `other` item says how many were left out. */
export const MAX_ITEMS = 500
/** Longest value preview, in characters. */
const MAX_VALUE = 120
/** Nesting depth (EXIF in Photoshop in TIFF ...). */
export const MAX_DEPTH = 4

/**
 * One inspection's state: the items so far, a byte budget (every nested block
 * is charged its length, at most 4x the input in total, each range once), and
 * the count of items over MAX_ITEMS.
 */
export interface Ctx {
  readonly items: MetadataItem[]
  /** Ranges read so far, by the buffer they sit in (two fresh buffers never collide). */
  readonly seen: WeakMap<ArrayBufferLike, Set<string>>
  bytes: number
  readonly maxBytes: number
  dropped: number
  /** Whether any item, listed or dropped past MAX_ITEMS, was `location` or `timed-metadata`. */
  location: boolean
  /** How many `location` items were reported (listed or dropped). */
  locations: number
  /**
   * Whether a value holding an ISO 6709 coordinate is location whatever its
   * label: the relay applies that rule to MP4 / QuickTime only.
   */
  readonly coordinates: boolean
}

export const newCtx = (input: number, coordinates = false): Ctx => ({
  items: [],
  seen: new WeakMap(),
  bytes: 0,
  maxBytes: 4 * Math.max(input, 1024),
  dropped: 0,
  location: false,
  locations: 0,
  coordinates,
})

/** Whether MAX_ITEMS is reached: walkers then skip work that can only yield non-location items. */
export const full = (ctx: Ctx): boolean => ctx.items.length >= MAX_ITEMS

/**
 * Charge the block `data` (read as `kind`) to the budget; false when that
 * range of that buffer was read before or the budget is spent.
 */
export const charge = (ctx: Ctx, kind: string, data: Uint8Array): boolean => {
  let ranges = ctx.seen.get(data.buffer)
  if (ranges === undefined) {
    ranges = new Set()
    ctx.seen.set(data.buffer, ranges)
  }
  const key = `${kind}:${data.byteOffset}:${data.length}`
  if (ranges.has(key)) return false
  ranges.add(key)
  ctx.bytes += data.length
  return ctx.bytes <= ctx.maxBytes
}

/** A printable preview: control characters become spaces, runs collapse, long values are cut. */
export const preview = (text: string): string | undefined => {
  const clean = text.replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ").replace(/\s+/g, " ").trim()
  if (clean === "") return undefined
  return clean.length > MAX_VALUE ? `${clean.slice(0, MAX_VALUE - 1)}…` : clean
}

/** `+40.2338-111.6585+1400/` as `40.2338, -111.6585`; undefined when `text` holds no ISO 6709 coordinate. */
export const isoCoordinate = (text: string): string | undefined => {
  const m = ISO6709.exec(text)
  if (m === null) return undefined
  const split = /^([+-]\d+(?:\.\d+)?)([+-]\d+(?:\.\d+)?)/.exec(m[0])
  if (split === null) return undefined
  const num = (s: string): string => String(Number(s))
  return `${num(split[1] ?? "")}, ${num(split[2] ?? "")}`
}

/**
 * Record an item. In an MP4 (`ctx.coordinates`), a value holding a coordinate
 * makes it `location` whatever its label says, as the relay's check does.
 */
export const add = (ctx: Ctx, category: MetadataCategory, source: string, label: string, value?: string): void => {
  const shown = value === undefined ? undefined : preview(value)
  // The whole value is checked, not the preview: a coordinate past 120 characters still counts.
  const coordinate = value === undefined || !ctx.coordinates ? undefined : isoCoordinate(value)
  // A value that is only a coordinate (`+40.2338-111.6585+1400/`) is shown as decimal degrees.
  const display = coordinate !== undefined && /^[+-]\d/.test(shown ?? "") ? coordinate : shown
  const item: MetadataItem = {
    category: coordinate !== undefined ? "location" : category,
    source,
    label,
    ...(display === undefined ? {} : { value: display }),
  }
  if (item.category === "location" || item.category === "timed-metadata") ctx.location = true
  if (item.category === "location") ctx.locations++
  if (ctx.items.length >= MAX_ITEMS) ctx.dropped++
  else ctx.items.push(item)
}

/**
 * Run `read` (a walker reading one block), then the relay's own `keep` check
 * on it: when the relay would refuse it (`check` returns true, or undefined
 * for a block it cannot check) and the walker reported no location from it,
 * one `location` item says so. So `hasLocation` never says less than the
 * relay finds, whatever this reader can name.
 */
export const checked = (ctx: Ctx, source: string, read: () => void, check: () => boolean | undefined): void => {
  const before = ctx.locations
  read()
  if (ctx.locations !== before) return
  let found: boolean | undefined
  try {
    found = check()
  } catch {
    found = undefined
  }
  if (found === undefined) add(ctx, "location", source, "Metadata this reader cannot check for location")
  else if (found) add(ctx, "location", source, "Location this reader cannot show")
}

/** UTF-8 when valid, else Latin-1 (old writers), for previews only. */
export const text = (bytes: Uint8Array): string => {
  const end = bytes.indexOf(0)
  const body = end < 0 ? bytes : bytes.subarray(0, end)
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(body)
  } catch {
    let out = ""
    for (let i = 0; i < body.length; i += 8192) out += String.fromCharCode(...body.subarray(i, i + 8192))
    return out
  }
}
