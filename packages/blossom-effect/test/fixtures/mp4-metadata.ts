/**
 * Synthetic MP4s with metadata for the stage 4 keep / keep-gps tests: the
 * shape of ./media.ts's `mp4()`, plus chunk offset tables (so tests can check
 * the sanitizer never moves media) and the metadata real cameras and phones
 * write: QuickTime `udta` atoms, Apple `mdta` keys, 3GPP `loci`, XMP, vendor
 * `uuid` boxes and a 64-bit-size box.
 */
import { box, bytes, EMPTY_UDTA_BODY, ftyp } from "./media.js"

const u16be = (n: number): number[] => [(n >>> 8) & 0xff, n & 0xff]
const u32be = (n: number): number[] => [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]
const FLAGS = [0, 0, 0, 0]

/** A box with a 64-bit largesize header. */
export const box64 = (kind: string, ...payload: ReadonlyArray<Uint8Array | readonly number[] | string>): Uint8Array => {
  const body = bytes(...payload)
  return bytes(u32be(1), kind, u32be(0), u32be(body.length + 16), body)
}

const tkhd = (width: number, height: number): Uint8Array => {
  const p = new Uint8Array(84)
  p.set(u16be(width), 76)
  p.set(u16be(height), 80)
  return box("tkhd", p)
}

const mdhd = (): Uint8Array => box("mdhd", FLAGS, u32be(0), u32be(0), u32be(1000), u32be(2500), [0x55, 0xc4, 0, 0])

export const hdlr = (handler: string, name = ""): Uint8Array => box("hdlr", FLAGS, u32be(0), handler, new Uint8Array(12), name, [0])

const stsd = (codec: string): Uint8Array => box("stsd", FLAGS, u32be(1), u32be(16), codec, new Uint8Array(8))

/** `stco` (32-bit) or `co64` (64-bit) with one chunk at `offset`. */
const chunkOffsets = (wide: boolean, offset: number): Uint8Array =>
  wide ? box("co64", FLAGS, u32be(1), u32be(0), u32be(offset)) : box("stco", FLAGS, u32be(1), u32be(offset))

/** One chunk at `offset` holding one sample of `size` bytes (`stsc`, `stsz`, then `stco` / `co64`). */
const sampleTables = (wide: boolean, offset: number, size: number): Uint8Array[] => [
  box("stsc", FLAGS, u32be(1), u32be(1), u32be(1), u32be(1)),
  box("stsz", FLAGS, u32be(0), u32be(1), u32be(size)),
  chunkOffsets(wide, offset),
]

const trak = (handler: string, codec: string, wide: boolean, offset: number, size: number, extra: Uint8Array[] = [], name = ""): Uint8Array =>
  box(
    "trak",
    tkhd(320, 240),
    box(
      "mdia",
      mdhd(),
      hdlr(handler, name),
      box("minf", box("vmhd", new Uint8Array(12)), box("stbl", stsd(codec), box("stts", new Uint8Array(8)), ...sampleTables(wide, offset, size)))
    ),
    ...extra
  )

const MDAT_BODY = [0, 0, 0, 1, 0x65, 0x88, 0x84, 0x00, 0x21, 0xff]

/** An extra track: its handler, codec and the bytes of its one sample (appended to `mdat`). */
export interface ExtraTrack {
  readonly handler: string
  readonly codec: string
  readonly sample?: string
}

export interface Mp4Opts {
  /** Boxes appended to `moov` after the tracks. */
  readonly moov?: Uint8Array[]
  /** Boxes appended to the video `trak`. */
  readonly videoTrak?: Uint8Array[]
  /** Top-level boxes after `mdat`. */
  readonly tail?: Uint8Array[]
  /** Extra tracks (e.g. a GPMF `meta` track), each with its own sample in `mdat`. */
  readonly tracks?: ReadonlyArray<ExtraTrack>
  /** The video track's `hdlr` name. */
  readonly handlerName?: string
}

/** A timed metadata sample carrying a coordinate: what a sanitized track must not leave behind in `mdat`. */
export const GPS_SAMPLE = "GPS5+40.2338-111.6585"

/**
 * ftyp, moov (one H.264 track with `stco`, one AAC track with `co64`, the
 * extra tracks, then `opts.moov`), mdat, `opts.tail`. The video and audio
 * chunks point at the mdat payload's first sample; each extra track's chunk
 * at its own sample after it.
 */
export const mp4m = (opts: Mp4Opts = {}): Uint8Array => {
  const head = ftyp()
  const extras = (opts.tracks ?? []).map((t) => bytes(t.sample ?? GPS_SAMPLE))
  const build = (offset: number): Uint8Array => {
    let at = offset + MDAT_BODY.length
    return box(
      "moov",
      box("mvhd", new Uint8Array(100)),
      trak("vide", "avc1", false, offset, MDAT_BODY.length, opts.videoTrak, opts.handlerName),
      trak("soun", "mp4a", true, offset, MDAT_BODY.length),
      ...(opts.tracks ?? []).map((t, i) => {
        const sample = extras[i] ?? new Uint8Array()
        const built = trak(t.handler, t.codec, false, at, sample.length)
        at += sample.length
        return built
      }),
      ...(opts.moov ?? [])
    )
  }
  const moov = build(head.length + build(0).length + 8)
  return bytes(head, moov, box("mdat", MDAT_BODY, ...extras), ...(opts.tail ?? []))
}

// =============================================================================
// Metadata atoms
// =============================================================================

export const GPS_ISO6709 = "+40.2338-111.6585/"

/** A QuickTime international text atom: 16-bit length, 16-bit language, text. */
const qtText = (kind: string, text: string): Uint8Array => box(kind, u16be(text.length), u16be(0x15c7), text)

export const XYZ = qtText("©xyz", GPS_ISO6709)
export const TOO = qtText("©too", "Lavf61.7.100")
export const DAY = qtText("©day", "2026-12-24T10:00:00Z")

/** 3GPP `loci`: full box, language, name, role, longitude, latitude, altitude, body, notes. */
export const LOCI = box("loci", FLAGS, u16be(0x15c7), "Provo\0", [0], u32be(0xff90_5a3c), u32be(0x0028_3be7), u32be(0), "Earth\0", "\0")

/** An iTunes / QuickTime `data` atom: type (1 = UTF-8), locale, value. */
const data = (value: string): Uint8Array => box("data", u32be(1), u32be(0), value)

/** QuickTime `keys`: full box, count, then (size, namespace `mdta`, name) entries. */
const keys = (names: string[], namespace = "mdta"): Uint8Array =>
  box("keys", FLAGS, u32be(names.length), ...names.map((n) => bytes(u32be(n.length + 8), namespace, n)))

/** An `ilst` item whose type is a be32 key index. */
const indexItem = (index: number, value: string): Uint8Array => bytes(u32be(8 + 8 + 8 + value.length), u32be(index), data(value))

export const APPLE_LOCATION_KEY = "com.apple.quicktime.location.ISO6709"
export const APPLE_MAKE_KEY = "com.apple.quicktime.make"

/**
 * A QuickTime moov-level `meta` (`mdta` handler, keys, ilst). `items` names
 * which key indexes carry a value; `iso` adds the version/flags of the ISO
 * full-box form.
 */
export const appleMeta = (opts: { items?: number[]; iso?: boolean; namespace?: string } = {}): Uint8Array => {
  const values: Record<number, string> = { 1: GPS_ISO6709, 2: "Apple" }
  return box(
    "meta",
    opts.iso === true ? FLAGS : [],
    hdlr("mdta"),
    keys([APPLE_LOCATION_KEY, APPLE_MAKE_KEY], opts.namespace),
    box("ilst", ...(opts.items ?? [1, 2]).map((i) => indexItem(i, values[i] ?? "")))
  )
}

/** iTunes-style `udta/meta` (`mdir` handler) with `©xyz` and `©too` items. */
export const itunesMeta = (): Uint8Array =>
  box("meta", FLAGS, hdlr("mdir"), box("ilst", box("©xyz", data(GPS_ISO6709)), box("©too", data("Lavf"))))

const XMP_UUID = [0xbe, 0x7a, 0xcf, 0xcb, 0x97, 0xa9, 0x42, 0xe8, 0x9c, 0x71, 0x99, 0x94, 0x91, 0xe3, 0xaf, 0xac]

export const xmpPacket = (gps: boolean): string =>
  '<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">' +
  '<rdf:Description xmlns:xmp="http://ns.adobe.com/xap/1.0/" xmlns:exif="http://ns.adobe.com/exif/1.0/" xmp:CreatorTool="TestCam 1.0"' +
  (gps ? ' exif:GPSLatitude="40,14.028N" exif:GPSLongitude="111,39.51W"' : "") +
  "/></rdf:RDF></x:xmpmeta><?xpacket end=\"w\"?>"

export const xmpUuid = (gps: boolean): Uint8Array => box("uuid", XMP_UUID, xmpPacket(gps))
export const xmpBox = (gps: boolean): Uint8Array => box("XMP_", xmpPacket(gps))

/** A vendor `uuid` box with an unknown payload. */
export const unknownUuid = (): Uint8Array => box("uuid", [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00], "vendor gps?")
export const unknownUuid64 = (): Uint8Array => box64("uuid", [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00], "vendor gps?")

/** A vendor `udta` child outside the keep allowlist (e.g. a camera's private block). */
export const VENDOR = box("Xtra", "private vendor block")

/** `udta` with location, encoder and date. */
export const udtaGps = (): Uint8Array => box("udta", XYZ, TOO, DAY)

/** Named MP4s with metadata, and what `validateMp4` decides before sanitizing, per mode. */
export type Expect = "ok" | "metadata" | "location"

export interface Case {
  readonly name: string
  readonly bytes: Uint8Array
  readonly strip: Expect
  readonly keep: Expect
  readonly keepGps: Expect
}

const c = (name: string, input: Uint8Array, strip: Expect, keep: Expect, keepGps: Expect): Case => ({ name, bytes: input, strip, keep, keepGps })

const stageCases = (): Case[] => [
  c("clean", mp4m(), "ok", "ok", "ok"),
  c("ffmpeg empty udta", mp4m({ moov: [box("udta", EMPTY_UDTA_BODY)] }), "ok", "ok", "ok"),
  c("udta ©xyz ©too ©day", mp4m({ moov: [udtaGps()] }), "metadata", "location", "ok"),
  c("udta ©too ©day", mp4m({ moov: [box("udta", TOO, DAY)] }), "metadata", "ok", "ok"),
  c("udta with terminator", mp4m({ moov: [box("udta", TOO, u32be(0))] }), "metadata", "ok", "ok"),
  c("trak udta ©xyz", mp4m({ videoTrak: [box("udta", XYZ, TOO)] }), "metadata", "location", "ok"),
  c("udta loci", mp4m({ moov: [box("udta", LOCI, TOO)] }), "metadata", "location", "ok"),
  c("apple meta", mp4m({ moov: [appleMeta()] }), "metadata", "location", "ok"),
  c("apple meta iso", mp4m({ moov: [appleMeta({ iso: true })] }), "metadata", "location", "ok"),
  c("apple meta make only", mp4m({ moov: [appleMeta({ items: [2] })] }), "metadata", "ok", "ok"),
  c("itunes udta meta", mp4m({ moov: [box("udta", itunesMeta(), DAY)] }), "metadata", "location", "ok"),
  c("xmp uuid gps", mp4m({ moov: [xmpUuid(true)] }), "metadata", "location", "ok"),
  c("xmp uuid clean", mp4m({ moov: [xmpUuid(false)] }), "metadata", "ok", "ok"),
  c("xmp uuid gps top-level", mp4m({ tail: [xmpUuid(true)] }), "metadata", "location", "ok"),
  c("udta XMP_ gps", mp4m({ moov: [box("udta", xmpBox(true), TOO)] }), "metadata", "location", "ok"),
  c("unknown uuid", mp4m({ moov: [unknownUuid()] }), "metadata", "location", "ok"),
  c("unknown uuid 64-bit top-level", mp4m({ tail: [unknownUuid64()] }), "metadata", "location", "ok"),
  c("udta 64-bit", mp4m({ moov: [box64("udta", XYZ, TOO, DAY)] }), "metadata", "location", "ok"),
  c("everything", mp4m({ moov: [udtaGps(), appleMeta(), xmpUuid(true), unknownUuid()], videoTrak: [box("udta", LOCI)], tail: [unknownUuid64()] }), "metadata", "location", "ok"),
  c("udta vendor child", mp4m({ moov: [box("udta", VENDOR, TOO)] }), "metadata", "metadata", "ok"),
  c("meta vendor child", mp4m({ moov: [box("meta", FLAGS, hdlr("mdir"), box("Xtra", "x"), box("ilst"))] }), "metadata", "metadata", "ok"),
  c("keys non-mdta namespace", mp4m({ moov: [appleMeta({ namespace: "udta" })] }), "metadata", "metadata", "ok"),
  // Review regressions: metadata containers outside a `meta`, or nested, must not go unscanned under keep.
  c("udta ilst ©xyz (no meta)", mp4m({ moov: [box("udta", box("ilst", box("\u00a9xyz", data(GPS_ISO6709))), TOO)] }), "metadata", "metadata", "ok"),
  c("udta hdlr keys ilst (no meta)", mp4m({ moov: [box("udta", hdlr("mdta"), keys([APPLE_LOCATION_KEY]), box("ilst", indexItem(1, GPS_ISO6709)))] }), "metadata", "metadata", "ok"),
  c("meta meta ilst ©xyz", mp4m({ moov: [box("meta", FLAGS, hdlr("mdir"), box("meta", FLAGS, hdlr("mdir"), box("ilst", box("\u00a9xyz", data(GPS_ISO6709)))))] }), "metadata", "location", "ok"),
  c("udta xml gps", mp4m({ moov: [box("udta", box("xml ", xmpPacket(true)), TOO)] }), "metadata", "location", "ok"),
  // Stage 4d: keep-gps keeps any box; a timed metadata track is location under keep (it can be a GPS log).
  c("unknown moov box", mp4m({ moov: [box("abcd", [1, 2, 3])] }), "metadata", "metadata", "ok"),
  c("gpmf track", mp4m({ tracks: [{ handler: "meta", codec: "gpmd" }], moov: [box("udta", TOO)] }), "metadata", "location", "ok"),
  c("apple mebx track", mp4m({ tracks: [{ handler: "meta", codec: "mebx" }] }), "metadata", "location", "ok"),
  c("camm track", mp4m({ tracks: [{ handler: "camm", codec: "camm" }] }), "metadata", "location", "ok"),
  c("timecode track", mp4m({ tracks: [{ handler: "tmcd", codec: "tmcd", sample: "\u0000\u0000\u0000\u0001" }] }), "metadata", "ok", "ok"),
  // A coordinate under a key that does not say Apple (ffmpeg's bare `location`), or as the value of any text atom.
  c("mdta key 'location'", mp4m({ moov: [box("meta", hdlr("mdta"), keys(["location"]), box("ilst", indexItem(1, GPS_ISO6709)))] }), "metadata", "location", "ok"),
  c("coordinate under a plain key", mp4m({ moov: [box("meta", hdlr("mdta"), keys(["com.example.where"]), box("ilst", indexItem(1, GPS_ISO6709)))] }), "metadata", "location", "ok"),
  c("udta ©inf coordinate", mp4m({ moov: [box("udta", qtText("\u00a9inf", `shot at ${GPS_ISO6709}`), TOO)] }), "metadata", "location", "ok"),
  c("iphone structural boxes", mp4m({ videoTrak: [box("tapt", box("clef", new Uint8Array(12))), box("tref", box("cdsc", u32be(3)))] }), "metadata", "ok", "ok"),
]

/** A DJI drone / dashcam subtitle sample: a 16-bit length, then the GPS log line. */
export const SUBTITLE_SAMPLE = "\u0000\u0031HOME(-111.6585,40.2338) GPS(-111.6585,40.2338,16)"

// Review regressions (stage 4e).
const reviewCases = (): Case[] => [
  // Subtitles are a GPS log on DJI drones and dashcams: timed text is location under keep, like timed metadata.
  c("text subtitle track", mp4m({ tracks: [{ handler: "text", codec: "tx3g", sample: SUBTITLE_SAMPLE }] }), "metadata", "location", "ok"),
  c("sbtl subtitle track", mp4m({ tracks: [{ handler: "sbtl", codec: "tx3g", sample: SUBTITLE_SAMPLE }] }), "metadata", "location", "ok"),
  c("subt subtitle track", mp4m({ tracks: [{ handler: "subt", codec: "wvtt" }] }), "metadata", "location", "ok"),
  c("clcp caption track", mp4m({ tracks: [{ handler: "clcp", codec: "c608" }] }), "metadata", "location", "ok"),
  // The whole value is scanned, not its first 4096 bytes.
  c("udta ©cmt coordinate past 4 KiB", mp4m({ moov: [box("udta", qtText("\u00a9cmt", `${"x".repeat(5000)} ${GPS_ISO6709}`), TOO)] }), "metadata", "location", "ok"),
  // A UUID is not a coordinate.
  c("udta ©cmt uuid", mp4m({ moov: [box("udta", qtText("\u00a9cmt", "urn:uuid:9f0c2a71-4821-4630-9b1e-0123456789ab"), TOO)] }), "metadata", "ok", "ok"),
  // An `hdlr` name holding a coordinate (`ffmpeg -metadata:s:v handler_name=...`): strip, Buzz's rule, does not read names.
  c("hdlr name coordinate", mp4m({ handlerName: GPS_ISO6709 }), "ok", "location", "ok"),
  c("meta hdlr name coordinate", mp4m({ moov: [box("meta", FLAGS, hdlr("mdir", GPS_ISO6709), box("ilst"))] }), "metadata", "location", "ok"),
]

export const cases = (): Case[] => [...stageCases(), ...reviewCases()]

/** Cases whose extra tracks only `keep` / `keep-gps` take: `strip` cannot fix them (one video, one audio track). */
export const TRACK_CASES = new Set([
  "gpmf track", "apple mebx track", "camm track", "timecode track",
  "text subtitle track", "sbtl subtitle track", "subt subtitle track", "clcp caption track",
])
