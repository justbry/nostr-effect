/**
 * Hand-built media byte arrays for the validator tests. Nothing here is a real
 * photo or video: each builder writes the smallest container that exercises one
 * rule of src/validate, so no binary fixture is checked in.
 */

/** Strings are written as Latin-1, one byte per char, the way the validators read box and chunk names. */
const latin1 = (s: string): Uint8Array => Uint8Array.from(s, (c) => c.charCodeAt(0) & 0xff)

export const bytes = (...parts: ReadonlyArray<Uint8Array | readonly number[] | string>): Uint8Array => {
  const chunks = parts.map((p) => (typeof p === "string" ? latin1(p) : Uint8Array.from(p)))
  const out = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0))
  let at = 0
  for (const c of chunks) {
    out.set(c, at)
    at += c.length
  }
  return out
}

const u16be = (n: number): number[] => [(n >>> 8) & 0xff, n & 0xff]
const u32be = (n: number): number[] => [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]
const u16le = (n: number): number[] => [n & 0xff, (n >>> 8) & 0xff]
const u24le = (n: number): number[] => [n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff]
const u32le = (n: number): number[] => [n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff]

// =============================================================================
// JPEG
// =============================================================================

const jpegSegment = (marker: number, payload: Uint8Array | readonly number[] | string): Uint8Array => {
  const body = bytes(payload)
  return bytes([0xff, marker], u16be(body.length + 2), body)
}

/** Canonical JFIF APP0: no thumbnail. */
export const JFIF_APP0 = jpegSegment(0xe0, bytes("JFIF\0", [1, 1, 0, 0, 1, 0, 1, 0, 0]))

export const jpegSof = (width: number, height: number): Uint8Array =>
  jpegSegment(0xc0, bytes([8], u16be(height), u16be(width), [1, 1, 0x11, 0]))

const JPEG_SOS = jpegSegment(0xda, [1, 1, 0, 0, 0x3f, 0])

/** SOI, optional segments, a frame header, one scan with a stuffed 0xff and an RST, EOI. */
export const jpeg = (opts: { width?: number; height?: number; before?: Uint8Array[]; trailing?: Uint8Array } = {}): Uint8Array =>
  bytes(
    [0xff, 0xd8],
    ...(opts.before ?? [JFIF_APP0]),
    jpegSof(opts.width ?? 1, opts.height ?? 1),
    JPEG_SOS,
    [0x12, 0x34, 0xff, 0x00, 0x56, 0xff, 0xd0, 0x78],
    [0xff, 0xd9],
    opts.trailing ?? []
  )

export const JPEG_EXIF_APP1 = jpegSegment(0xe1, bytes("Exif\0\0", [0x4d, 0x4d, 0, 0x2a]))
export const JPEG_COMMENT = jpegSegment(0xfe, "hello")
export const JPEG_ADOBE = jpegSegment(0xee, bytes("Adobe", [0, 100, 0, 0, 0, 0, 1]))
/** A JFIF APP0 that claims a 1x1 thumbnail but carries none. */
export const JFIF_BAD_THUMB = jpegSegment(0xe0, bytes("JFIF\0", [1, 1, 0, 0, 1, 0, 1, 1, 1]))

// =============================================================================
// PNG
// =============================================================================

const PNG_SIG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]

/** A chunk with a zero CRC: the validator walks lengths and types, not checksums. */
export const pngChunk = (kind: string, payload: Uint8Array | readonly number[] | string = []): Uint8Array => {
  const body = bytes(payload)
  return bytes(u32be(body.length), kind, body, [0, 0, 0, 0])
}

export const png = (opts: { width?: number; height?: number; extra?: Uint8Array[]; trailing?: Uint8Array } = {}): Uint8Array =>
  bytes(
    PNG_SIG,
    pngChunk("IHDR", bytes(u32be(opts.width ?? 1), u32be(opts.height ?? 1), [8, 6, 0, 0, 0])),
    ...(opts.extra ?? []),
    pngChunk("IDAT", [0x78, 0x9c, 0x63, 0, 0]),
    pngChunk("IEND"),
    opts.trailing ?? []
  )

// =============================================================================
// WebP
// =============================================================================

export const riffChunk = (kind: string, payload: Uint8Array | readonly number[] | string): Uint8Array => {
  const body = bytes(payload)
  return bytes(kind, u32le(body.length), body, body.length & 1 ? [0] : [])
}

export const riff = (chunks: Uint8Array[], sizeDelta = 0): Uint8Array => {
  const body = bytes("WEBP", ...chunks)
  return bytes("RIFF", u32le(body.length + sizeDelta), body)
}

/** A lossy VP8 key-frame header: frame tag, start code, 14-bit width and height. */
export const vp8 = (width = 1, height = 1): Uint8Array =>
  riffChunk("VP8 ", bytes([0x50, 0x01, 0x00, 0x9d, 0x01, 0x2a], u16le(width), u16le(height)))

export const vp8l = (width = 1, height = 1): Uint8Array =>
  riffChunk("VP8L", bytes([0x2f], u32le(((width - 1) & 0x3fff) | (((height - 1) & 0x3fff) << 14)), [0]))

export const vp8x = (flags: number, width = 1, height = 1): Uint8Array =>
  riffChunk("VP8X", bytes([flags, 0, 0, 0], u24le(width - 1), u24le(height - 1)))

export const webpSimple = (width = 1, height = 1): Uint8Array => riff([vp8(width, height)])

export const webpExtended = (flags = 0x10, extra: Uint8Array[] = []): Uint8Array =>
  riff([vp8x(flags, 2, 3), riffChunk("ALPH", [0]), vp8(2, 3), ...extra])

/** An ANMF frame: 16-byte frame header then the frame's image chunks. */
export const anmf = (inner: Uint8Array[]): Uint8Array => riffChunk("ANMF", bytes(new Uint8Array(16), ...inner))

export const webpAnimated = (frame: Uint8Array[] = [vp8()]): Uint8Array =>
  riff([vp8x(0x02, 1, 1), riffChunk("ANIM", [0, 0, 0, 0, 0, 0]), anmf(frame)])

// =============================================================================
// GIF
// =============================================================================

export const GIF_GCE = [0x21, 0xf9, 0x04, 0, 0, 0, 0, 0x00]
export const GIF_NETSCAPE = bytes([0x21, 0xff, 0x0b], "NETSCAPE2.0", [0x03, 0x01, 0, 0, 0x00])
export const GIF_COMMENT = bytes([0x21, 0xfe, 0x03], "abc", [0x00])
export const GIF_XMP = bytes([0x21, 0xff, 0x0b], "XMP DataXMP", [0x01, 0x00, 0x00])

const GIF_IMAGE = bytes([0x2c, 0, 0, 0, 0, 1, 0, 1, 0, 0x00], [0x02, 0x02, 0x4c, 0x01, 0x00])

export const gif = (opts: { width?: number; height?: number; ext?: Uint8Array[]; trailing?: Uint8Array; sig?: string } = {}): Uint8Array =>
  bytes(
    opts.sig ?? "GIF89a",
    u16le(opts.width ?? 1),
    u16le(opts.height ?? 1),
    [0x80, 0, 0],
    [0, 0, 0, 0xff, 0xff, 0xff],
    ...(opts.ext ?? [bytes(GIF_GCE)]),
    GIF_IMAGE,
    [0x3b],
    opts.trailing ?? []
  )

// =============================================================================
// MP4
// =============================================================================

export const box = (kind: string, ...payload: ReadonlyArray<Uint8Array | readonly number[] | string>): Uint8Array => {
  const body = bytes(...payload)
  return bytes(u32be(body.length + 8), kind, body)
}

export const ftyp = (major = "isom", compat: string[] = ["isom", "avc1"]): Uint8Array =>
  box("ftyp", major, u32be(0x200), ...compat)

const tkhd = (width: number, height: number): Uint8Array => {
  const p = new Uint8Array(84)
  p.set(u16be(width), 76)
  p.set(u16be(height), 80)
  return box("tkhd", p)
}

const mdhd = (timescale: number, duration: number): Uint8Array =>
  box("mdhd", [0, 0, 0, 0], u32be(0), u32be(0), u32be(timescale), u32be(duration), [0x55, 0xc4, 0, 0])

const hdlr = (handler: string): Uint8Array => box("hdlr", [0, 0, 0, 0, 0, 0, 0, 0], handler, new Uint8Array(12), [0])

const stsd = (codec: string): Uint8Array => box("stsd", [0, 0, 0, 0], u32be(1), u32be(16), codec, new Uint8Array(8))

export interface TrackOpts {
  readonly handler?: string
  readonly codec?: string
  readonly width?: number
  readonly height?: number
  readonly timescale?: number
  readonly duration?: number
}

export const trak = (o: TrackOpts = {}): Uint8Array =>
  box(
    "trak",
    tkhd(o.width ?? 320, o.height ?? 240),
    box(
      "mdia",
      mdhd(o.timescale ?? 1000, o.duration ?? 2500),
      hdlr(o.handler ?? "vide"),
      box("minf", box("vmhd", new Uint8Array(12)), box("stbl", stsd(o.codec ?? "avc1"), box("stts", new Uint8Array(8))))
    )
  )

export const AUDIO: TrackOpts = { handler: "soun", codec: "mp4a" }

export const moov = (tracks: Uint8Array[] = [trak()], extra: Uint8Array[] = []): Uint8Array =>
  box("moov", box("mvhd", new Uint8Array(100)), ...tracks, ...extra)

export const MDAT = box("mdat", [0, 0, 0, 1, 0x65, 0x88])

/** The 53-byte empty `udta` ffmpeg writes. */
export const EMPTY_UDTA_BODY = Uint8Array.from([
  0, 0, 0, 0x35, 0x6d, 0x65, 0x74, 0x61, 0, 0, 0, 0, 0, 0, 0, 0x21, 0x68, 0x64, 0x6c, 0x72, 0, 0, 0, 0, 0, 0,
  0, 0, 0x6d, 0x64, 0x69, 0x72, 0x61, 0x70, 0x70, 0x6c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0x69, 0x6c,
  0x73, 0x74,
])

export const mp4 = (opts: { ftyp?: Uint8Array; moov?: Uint8Array; tail?: Uint8Array[]; moovLast?: boolean } = {}): Uint8Array => {
  const head = opts.ftyp ?? ftyp()
  const m = opts.moov ?? moov([trak(), trak(AUDIO)])
  const rest = opts.tail ?? []
  return opts.moovLast ? bytes(head, MDAT, m, ...rest) : bytes(head, m, MDAT, ...rest)
}

// =============================================================================
// Generic files
// =============================================================================

export const PDF = bytes("%PDF-1.7\n%\xe2\xe3\n1 0 obj\n<<>>\nendobj\n%%EOF\n")
export const ELF = bytes([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], new Uint8Array(8))
export const PE = bytes("MZ", new Uint8Array(14))
export const MACHO = bytes([0xcf, 0xfa, 0xed, 0xfe], new Uint8Array(12))
export const ZIP = bytes([0x50, 0x4b, 0x03, 0x04], new Uint8Array(12))
export const GZIP = bytes([0x1f, 0x8b, 0x08, 0], new Uint8Array(8))
export const HTML = bytes("  \n<html><body>x</body></html>")
export const XML = bytes("\t<?xml version=\"1.0\"?><svg/>")
export const WAV = bytes("RIFF", u32le(4), "WAVE")
export const MP3 = bytes("ID3", [4, 0, 0, 0, 0, 0, 0])
export const FLAC = bytes("fLaC", [0, 0, 0, 0x22])
export const OGG = bytes("OggS", [0, 2, 0, 0])
export const WEBM = bytes([0x1a, 0x45, 0xdf, 0xa3, 0x9f, 0x42, 0x86, 0x81])
export const MOV = bytes(ftyp("qt  ", ["qt  "]), moov([trak()]), MDAT)
export const M4A = bytes(ftyp("M4A ", ["M4A "]), moov([trak(AUDIO)]), MDAT)
export const HEIC = bytes(ftyp("heic", ["mif1", "heic"]))
export const TEXT = bytes("just some plain text\n")

/** Every fixture, named, for the differential test. */
export const corpus = (): Array<[string, Uint8Array]> => [
  ["jpeg", jpeg()],
  ["jpeg-adobe", jpeg({ before: [JFIF_APP0, JPEG_ADOBE] })],
  ["jpeg-exif", jpeg({ before: [JFIF_APP0, JPEG_EXIF_APP1] })],
  ["jpeg-comment", jpeg({ before: [JPEG_COMMENT] })],
  ["jpeg-bad-thumb", jpeg({ before: [JFIF_BAD_THUMB] })],
  ["jpeg-trailing", jpeg({ trailing: bytes([0]) })],
  ["jpeg-bomb", jpeg({ width: 10000, height: 10000 })],
  ["png", png()],
  ["png-gama", png({ extra: [pngChunk("gAMA", u32be(45455))] })],
  ["png-snapshot", png({ extra: [pngChunk("tEXt", bytes("buzz_agent_snapshot\0{}"))] })],
  ["png-text", png({ extra: [pngChunk("tEXt", bytes("Comment\0hi"))] })],
  ["png-exif", png({ extra: [pngChunk("eXIf", [0x4d, 0x4d])] })],
  ["png-time", png({ extra: [pngChunk("tIME", new Uint8Array(7))] })],
  ["png-trailing", png({ trailing: bytes([0]) })],
  ["png-bomb", png({ width: 6000, height: 6000 })],
  ["webp", webpSimple(3, 2)],
  ["webp-lossless", riff([vp8l(4, 5)])],
  ["webp-vp8x", webpExtended()],
  ["webp-icc", webpExtended(0x30)],
  ["webp-exif-chunk", webpExtended(0x10, [riffChunk("EXIF", [1, 2])])],
  ["webp-anim", webpAnimated()],
  ["webp-anim-xmp", webpAnimated([vp8(), riffChunk("XMP ", [1])])],
  ["webp-size", riff([vp8()], 2)],
  ["gif", gif()],
  ["gif87", gif({ sig: "GIF87a", ext: [] })],
  ["gif-loop", gif({ ext: [GIF_NETSCAPE, bytes(GIF_GCE)] })],
  ["gif-comment", gif({ ext: [GIF_COMMENT] })],
  ["gif-xmp", gif({ ext: [GIF_XMP] })],
  ["gif-trailing", gif({ trailing: bytes([0]) })],
  ["gif-bomb", gif({ width: 65535, height: 65535 })],
  ["mp4", mp4()],
  ["mp4-video-only", mp4({ moov: moov([trak()]) })],
  ["mp4-udta", mp4({ moov: moov([trak()], [box("udta", EMPTY_UDTA_BODY)]) })],
  ["mp4-udta-gps", mp4({ moov: moov([trak()], [box("udta", box("©xyz", "+40.0-074.0/"))]) })],
  ["mp4-meta", mp4({ moov: moov([trak()], [box("meta", [0, 0, 0, 0])]) })],
  ["mp4-uuid", mp4({ tail: [box("uuid", new Uint8Array(16))] })],
  ["mp4-moov-last", mp4({ moovLast: true })],
  ["mp4-hevc", mp4({ moov: moov([trak({ codec: "hev1" })]) })],
  ["mp4-long", mp4({ moov: moov([trak({ duration: 601_000 })]) })],
  ["mp4-4k", mp4({ moov: moov([trak({ width: 4000, height: 4000 })]) })],
  ["mp4-two-video", mp4({ moov: moov([trak(), trak()]) })],
  ["mp4-two-audio", mp4({ moov: moov([trak(), trak(AUDIO), trak(AUDIO)]) })],
  ["mp4-audio-only", mp4({ moov: moov([trak(AUDIO)]) })],
  ["mp4-opus", mp4({ moov: moov([trak(), trak({ handler: "soun", codec: "Opus" })]) })],
  ["mp4-text-track", mp4({ moov: moov([trak(), trak({ handler: "text", codec: "tx3g" })]) })],
  ["mp4-timescale-0", mp4({ moov: moov([trak({ timescale: 0 })]) })],
  ["mp4-mdat-no-moov", bytes(ftyp(), MDAT)],
  ["mp4-no-moov", bytes(ftyp(), box("free", [0]))],
  ["mov", MOV],
  ["m4a", M4A],
  ["heic", HEIC],
  ["pdf", PDF],
  ["elf", ELF],
  ["pe", PE],
  ["macho", MACHO],
  ["zip", ZIP],
  ["gzip", GZIP],
  ["html", HTML],
  ["xml", XML],
  ["wav", WAV],
  ["mp3", MP3],
  ["flac", FLAC],
  ["ogg", OGG],
  ["webm", WEBM],
  ["text", TEXT],
  ["empty", new Uint8Array(0)],
]

// =============================================================================
// Metadata (stage 4): EXIF/TIFF, XMP, IPTC and the containers that carry them
// =============================================================================

/** One TIFF field; `encode` writes its value bytes in the block's byte order. */
export interface TiffField {
  readonly tag: number
  readonly type: number
  readonly count: number
  readonly encode: (le: boolean) => number[]
}

const w16 = (le: boolean, n: number): number[] => (le ? u16le(n) : u16be(n))
const w32 = (le: boolean, n: number): number[] => (le ? u32le(n) : u32be(n))

export const tiffAscii = (tag: number, s: string): TiffField => ({
  tag,
  type: 2,
  count: s.length + 1,
  encode: () => [...latin1(s), 0],
})
export const tiffShort = (tag: number, v: number): TiffField => ({ tag, type: 3, count: 1, encode: (le) => w16(le, v) })
export const tiffRational = (tag: number, values: ReadonlyArray<readonly [number, number]>): TiffField => ({
  tag,
  type: 5,
  count: values.length,
  encode: (le) => values.flatMap(([n, d]) => [...w32(le, n), ...w32(le, d)]),
})
export const tiffUndefined = (tag: number, data: Uint8Array): TiffField => ({ tag, type: 7, count: data.length, encode: () => [...data] })

/** A GPS IFD body: latitude 40°26'46.14"N, longitude 79°58'56.4"W. */
export const GPS_FIELDS: TiffField[] = [
  tiffAscii(0x0001, "N"),
  tiffRational(0x0002, [[40, 1], [26, 1], [4614, 100]]),
  tiffAscii(0x0003, "W"),
  tiffRational(0x0004, [[79, 1], [58, 1], [5640, 100]]),
]

export const CAMERA_FIELDS = (orientation = 1): TiffField[] => [
  tiffAscii(0x010f, "Canon"),
  tiffAscii(0x0110, "EOS R5"),
  tiffShort(0x0112, orientation),
]

/**
 * A TIFF block: header, IFD0 (plus a GPSInfo pointer when `gps` is given),
 * the GPS IFD, then the out-of-line values.
 */
export const tiff = (opts: { le?: boolean | undefined; ifd0?: TiffField[] | undefined; gps?: TiffField[] | undefined } = {}): Uint8Array => {
  const le = opts.le ?? false
  const ifd0 = opts.ifd0 ?? CAMERA_FIELDS()
  const gps = opts.gps
  const n0 = ifd0.length + (gps === undefined ? 0 : 1)
  const ifd0At = 8
  const gpsAt = ifd0At + 2 + 12 * n0 + 4
  const dataAt = gpsAt + (gps === undefined ? 0 : 2 + 12 * gps.length + 4)
  const data: number[] = []
  const table = (fields: ReadonlyArray<TiffField>, extra: number[][] = []): number[] => {
    const out: number[] = [...w16(le, fields.length + extra.length)]
    for (const f of fields) {
      const value = f.encode(le)
      out.push(...w16(le, f.tag), ...w16(le, f.type), ...w32(le, f.count))
      if (value.length <= 4) out.push(...value, ...new Array<number>(4 - value.length).fill(0))
      else {
        out.push(...w32(le, dataAt + data.length))
        data.push(...value, ...(value.length & 1 ? [0] : []))
      }
    }
    for (const e of extra) out.push(...e)
    out.push(0, 0, 0, 0)
    return out
  }
  const gpsPointer = gps === undefined ? [] : [[...w16(le, 0x8825), ...w16(le, 4), ...w32(le, 1), ...w32(le, gpsAt)]]
  // Out-of-line values follow both tables: IFD0's first, then the GPS IFD's.
  const t0 = table(ifd0, gpsPointer)
  const tg = gps === undefined ? [] : table(gps)
  return bytes(le ? [0x49, 0x49, 0x2a, 0] : [0x4d, 0x4d, 0, 0x2a], w32(le, ifd0At), t0, tg, data)
}

export const exifBlock = (t: Uint8Array): Uint8Array => bytes("Exif\0\0", t)

/** An XMP packet with the camera make, and optionally GPS (attribute form) and a city (element form). */
export const xmpPacket = (opts: { gps?: boolean | undefined; city?: boolean | undefined; pad?: number | undefined } = {}): Uint8Array =>
  bytes(
    '<?xpacket begin="\xef\xbb\xbf" id="W5M0MpCehiHzreSzNTczkc9d"?>',
    '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">',
    '<rdf:Description rdf:about="" tiff:Make="Canon"',
    opts.gps ? ' exif:GPSLatitude="40,26.769N" exif:GPSLongitude="79,58.94W"' : "",
    ">",
    opts.city ? "<photoshop:City>Pittsburgh</photoshop:City>" : "",
    "<dc:format>image/jpeg</dc:format></rdf:Description></rdf:RDF></x:xmpmeta>",
    " ".repeat(opts.pad ?? 0),
    '<?xpacket end="w"?>'
  )

/** IPTC-IIM datasets `[record, dataset, value]`. */
export const iptc = (datasets: ReadonlyArray<readonly [number, number, string]>): Uint8Array =>
  bytes(...datasets.map(([r, d, v]) => bytes([0x1c, r, d], u16be(v.length), v)))

export const IPTC_CITY = iptc([[2, 5, "Title"], [2, 90, "Pittsburgh"], [2, 101, "USA"]])
export const IPTC_PLAIN = iptc([[2, 5, "Title"], [2, 120, "A caption"]])

/** Photoshop image resources: one 8BIM block per `[id, data]`. */
export const photoshop = (resources: ReadonlyArray<readonly [number, Uint8Array]>): Uint8Array =>
  bytes(
    "Photoshop 3.0\0",
    ...resources.map(([id, data]) => bytes("8BIM", u16be(id), [0, 0], u32be(data.length), data, data.length & 1 ? [0] : []))
  )

export const jpegApp = (marker: number, payload: Uint8Array | string): Uint8Array => jpegSegment(marker, payload)
export const jpegExif = (t: Uint8Array): Uint8Array => jpegSegment(0xe1, exifBlock(t))
export const jpegXmp = (packet: Uint8Array): Uint8Array => jpegSegment(0xe1, bytes("http://ns.adobe.com/xap/1.0/\0", packet))
/** An extended-XMP APP1 chunk: GUID, full length, offset, data. */
export const jpegXmpExt = (guid: string, full: number, offset: number, data: Uint8Array): Uint8Array =>
  jpegSegment(0xe1, bytes("http://ns.adobe.com/xmp/extension/\0", guid.padEnd(32, "0").slice(0, 32), u32be(full), u32be(offset), data))
export const JPEG_ICC = jpegSegment(0xe2, bytes("ICC_PROFILE\0", [1, 1], new Uint8Array(16)))
export const JPEG_MPF = jpegSegment(0xe2, bytes("MPF\0", [0x4d, 0x4d, 0, 0x2a, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0]))
export const jpegPhotoshop = (resources: ReadonlyArray<readonly [number, Uint8Array]>): Uint8Array =>
  jpegSegment(0xed, photoshop(resources))

/** A camera JPEG: JFIF, EXIF (optionally with GPS), XMP, ICC, IPTC and a comment. */
export const cameraJpeg = (opts: { le?: boolean; gps?: boolean; orientation?: number } = {}): Uint8Array =>
  jpeg({
    before: [
      JFIF_APP0,
      jpegExif(tiff({ le: opts.le, ifd0: CAMERA_FIELDS(opts.orientation), gps: opts.gps ? GPS_FIELDS : undefined })),
      jpegXmp(xmpPacket({ gps: opts.gps, city: opts.gps })),
      JPEG_ICC,
      jpegPhotoshop([[0x0404, opts.gps ? IPTC_CITY : IPTC_PLAIN]]),
      JPEG_COMMENT,
    ],
  })

/** Hex-encode a block the way ImageMagick writes a PNG raw profile. */
export const rawProfile = (type: string, data: Uint8Array): Uint8Array => {
  const hex = Array.from(data, (b) => b.toString(16).padStart(2, "0")).join("")
  const lines = hex.match(/.{1,72}/g) ?? []
  return bytes(`Raw profile type ${type}\0\n${type}\n${String(data.length).padStart(8, " ")}\n${lines.join("\n")}\n`)
}

export const pngItxt = (key: string, text: Uint8Array | string, compressed = false): Uint8Array =>
  pngChunk("iTXt", bytes(key, [0, compressed ? 1 : 0, 0], "", [0], "", [0], text))

export const PNG_ICCP = pngChunk("iCCP", bytes("icc\0", [0], [0x78, 0x9c, 0x03, 0x00]))
export const PNG_PHYS = pngChunk("pHYs", bytes(u32be(2835), u32be(2835), [1]))
export const PNG_TIME = pngChunk("tIME", bytes(u16be(2026), [12, 24, 8, 0, 0]))

/** A camera PNG: eXIf (optionally with GPS), iCCP, pHYs, iTXt XMP, tIME. */
export const cameraPng = (opts: { le?: boolean; gps?: boolean; orientation?: number } = {}): Uint8Array =>
  png({
    extra: [
      PNG_ICCP,
      PNG_PHYS,
      pngChunk("eXIf", tiff({ le: opts.le ?? true, ifd0: CAMERA_FIELDS(opts.orientation), gps: opts.gps ? GPS_FIELDS : undefined })),
      pngItxt("XML:com.adobe.xmp", xmpPacket({ gps: opts.gps })),
      PNG_TIME,
    ],
  })

/** A camera WebP: VP8X with ICC, EXIF and XMP flags and chunks. */
export const cameraWebp = (opts: { le?: boolean; gps?: boolean; orientation?: number } = {}): Uint8Array =>
  riff([
    vp8x(0x20 | 0x10 | 0x08 | 0x04, 2, 3),
    riffChunk("ICCP", new Uint8Array(12)),
    riffChunk("ALPH", [0]),
    vp8(2, 3),
    riffChunk("EXIF", tiff({ le: opts.le ?? true, ifd0: CAMERA_FIELDS(opts.orientation), gps: opts.gps ? GPS_FIELDS : undefined })),
    riffChunk("XMP ", xmpPacket({ gps: opts.gps })),
  ])

/** The XMP application extension as writers store it: the raw packet and the 258-byte magic trailer. */
export const gifXmp = (packet: Uint8Array): Uint8Array => {
  const trailer = [0x01, ...Array.from({ length: 256 }, (_, k) => 0xff - k), 0x00]
  return bytes([0x21, 0xff, 0x0b], "XMP DataXMP", packet, trailer)
}

/** A GIF with a comment, a loop block and XMP (optionally with GPS). */
export const cameraGif = (opts: { gps?: boolean | undefined } = {}): Uint8Array =>
  gif({ ext: [GIF_NETSCAPE, GIF_COMMENT, gifXmp(xmpPacket({ gps: opts.gps })), bytes(GIF_GCE)] })

/**
 * Every metadata fixture, named, with whether it carries location: true,
 * false, or "unchecked" for metadata `keep` refuses unread (outside its
 * allow-list: MPF, an unknown chunk).
 */
export const metadataCorpus = (): Array<[string, Uint8Array, boolean | "unchecked"]> => [
  ["jpeg-camera-mm", cameraJpeg(), false],
  ["jpeg-camera-ii", cameraJpeg({ le: true }), false],
  ["jpeg-gps-mm", cameraJpeg({ gps: true }), true],
  ["jpeg-gps-ii", cameraJpeg({ le: true, gps: true }), true],
  ["jpeg-rotated", cameraJpeg({ orientation: 6 }), false],
  ["jpeg-exif-gps-only", jpeg({ before: [JFIF_APP0, jpegExif(tiff({ gps: GPS_FIELDS }))] }), true],
  ["jpeg-xmp-gps-only", jpeg({ before: [jpegXmp(xmpPacket({ gps: true }))] }), true],
  ["jpeg-iptc-city", jpeg({ before: [jpegPhotoshop([[0x0404, IPTC_CITY]])] }), true],
  ["jpeg-mpf", jpeg({ before: [JFIF_APP0, JPEG_MPF, JFIF_BAD_THUMB] }), "unchecked"],
  ["png-camera", cameraPng(), false],
  ["png-camera-mm", cameraPng({ le: false }), false],
  ["png-gps", cameraPng({ gps: true }), true],
  ["png-rotated", cameraPng({ orientation: 8 }), false],
  ["png-raw-exif-gps", png({ extra: [pngChunk("tEXt", rawProfile("exif", exifBlock(tiff({ gps: GPS_FIELDS }))))] }), true],
  ["png-raw-exif", png({ extra: [pngChunk("tEXt", rawProfile("exif", exifBlock(tiff())))] }), false],
  ["png-ztxt-xmp", png({ extra: [pngChunk("zTXt", bytes("XML:com.adobe.xmp\0\0", [0x78, 0x9c, 0x03, 0x00]))] }), true],
  ["png-itxt-compressed-xmp", png({ extra: [pngItxt("XML:com.adobe.xmp", bytes([0x78, 0x9c, 0x03, 0x00]), true)] }), true],
  ["png-text-comment", png({ extra: [pngChunk("tEXt", bytes("Comment\0hello"))] }), false],
  // Compressed text cannot be read without an inflater: `keep` counts it as location.
  ["png-ztxt-comment", png({ extra: [pngChunk("zTXt", bytes("Comment\0\0", [0x78, 0x9c, 0x03, 0x00]))] }), true],
  ["webp-camera", cameraWebp(), false],
  ["webp-gps", cameraWebp({ gps: true }), true],
  ["webp-gps-mm", cameraWebp({ le: false, gps: true }), true],
  ["webp-rotated", cameraWebp({ orientation: 3 }), false],
  ["webp-anim-xmp-gps", webpAnimated([vp8(), riffChunk("XMP ", xmpPacket({ gps: true }))]), true],
  ["webp-unknown", webpExtended(0x10, [riffChunk("ZZZZ", [1, 2, 3])]), "unchecked"],
  ["gif-camera", cameraGif(), false],
  ["gif-gps", cameraGif({ gps: true }), true],
  ["gif-plain-text", gif({ ext: [bytes([0x21, 0x01, 0x0c], new Uint8Array(12), [0x02, 0x41, 0x42, 0x00]), bytes(GIF_GCE)] }), false],
]
