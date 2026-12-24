/**
 * Third photo review: `keep` is an allow-list. Known carriers are parsed and
 * cleaned; every other segment, chunk or extension is refused by the relay
 * and dropped by the sanitizer. Also: exiftool-style XMP names, the EXIF
 * walk's new rules, exhaustion bounds, and ordinary camera files keeping
 * their non-location metadata.
 */
import { Effect } from "effect"
import { describe, expect, test } from "vite-plus/test"
import { inspect } from "../src/inspect/index.js"
import { sanitize } from "../src/sanitize/index.js"
import { isXmpLocationQName, textHasLocation, xmpHasLocation } from "../src/sanitize/xmp.js"
import { MediaError, sniff, validateImage } from "../src/validate/index.js"
import * as F from "./fixtures/media.js"

const { bytes } = F

const u16be = (n: number): number[] => [(n >> 8) & 255, n & 255]
const u32be = (n: number): number[] => [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]

const validate = (b: Uint8Array): string => {
  const kind = sniff(b)
  if (kind === undefined) return "unrecognised"
  try {
    validateImage(b, kind, 64 * 1024 * 1024, "keep")
    return "ok"
  } catch (error) {
    if (!(error instanceof MediaError)) throw error
    return error.message
  }
}

const keep = (b: Uint8Array): Uint8Array => {
  const out = Effect.runSync(sanitize(b, { mode: "keep" }))
  if (out.kind !== "clean") throw new Error("unexpected needs-reencode")
  return out.bytes
}

/** Refused as is; the sanitized copy validates, has no location, and equals `expected` when given. */
const expectDropped = (file: Uint8Array, expected?: Uint8Array): void => {
  expect(validate(file)).not.toBe("ok")
  expect(inspect(file).hasLocation).toBe(true)
  const out = keep(file)
  expect(validate(out)).toBe("ok")
  expect(inspect(out).hasLocation).toBe(false)
  if (expected !== undefined) expect(out).toEqual(expected)
}

/** Accepted and left byte for byte. */
const expectKept = (file: Uint8Array): void => {
  expect(validate(file)).toBe("ok")
  expect(keep(file)).toEqual(file)
  expect(inspect(file).hasLocation).toBe(false)
}

describe("XMP names, read as exiftool reads them", () => {
  const CLEAN = [
    "xmp:CreatorTool", "xmp:CreateDate", "xmp:ModifyDate", "xmp:Rating", "xmpMM:DocumentID", "xmpMM:History", "stEvt:softwareAgent",
    "dc:format", "dc:title", "dc:creator", "dc:rights", "dc:subject", "dc:relation", "photoshop:ColorMode", "photoshop:ICCProfile",
    "photoshop:DateCreated", "photoshop:AuthorsPosition", "photoshop:SupplementalCategories", "tiff:Make", "tiff:Model",
    "tiff:Orientation", "tiff:XResolution", "tiff:YCbCrPositioning", "exif:ExposureTime", "exif:FNumber", "exif:DateTimeOriginal",
    "exif:ISOSpeedRatings", "exif:FocalPlaneXResolution", "exif:SubjectDistanceRange", "exif:Saturation", "aux:Lens",
    "aux:SerialNumber", "crs:AutoLateralCA", "crs:LocalExposure", "crs:LocalContrast2012", "crs:Clarity2012", "xmpG:opacity",
    "rdf:Alt", "rdf:about", "rdf:parseType", "x:xmptk", "xmpRights:WebStatement", "xmpDM:altTimecode", "mwg-rs:Regions",
    "xmlns:EarthPos",
  ]
  const LOCATION = [
    "exif:GPSLatitude", "exif:GPSAltitude", "drone-dji:GpsLongtitude", "drone-dji:Latitude", "drone-dji:AbsoluteAltitude",
    "photoshop:City", "photoshop:State", "photoshop:Country", "Iptc4xmpCore:Location", "Iptc4xmpCore:CiAdrCity",
    "Iptc4xmpExt:Sublocation", "Iptc4xmpExt:WorldRegion", "xmpDM:shotLocation", "dwc:eventDate", "dwc:locality",
    "EarthPos:Longitude", "Device:EarthPos", "exif:LocationAreaCode", "exif:MobileCountryCode", "geo:lat", "geo:lon",
  ]

  test("common clean names are not location; location names are", () => {
    expect(CLEAN.filter((n) => isXmpLocationQName(n))).toEqual([])
    expect(LOCATION.filter((n) => !isXmpLocationQName(n))).toEqual([])
  })

  test("an element name ends at any non-name character; an attribute may follow a quote", () => {
    for (const body of [
      "<exif:GPSLatitude,>40,26.769N</exif:GPSLatitude>",
      '<exif:GPSLatitude="">40,26.769N</exif:GPSLatitude>',
      "<exif:GPSLatitude!>40,26.769N</exif:GPSLatitude>",
    ]) {
      expect(xmpHasLocation(bytes(`<rdf:Description rdf:about="">${body}</rdf:Description>`))).toBe(true)
    }
    expect(xmpHasLocation(bytes('<rdf:Description rdf:about=""exif:GPSLatitude="40,26.769N"/>'))).toBe(true)
    expect(xmpHasLocation(bytes('<rdf:Description exif:GPSLatitude,="40,26.769N"/>'))).toBe(true)
    // A namespace bound to Darwin Core under another prefix.
    expect(xmpHasLocation(bytes('<rdf:Description xmlns:d="http://rs.tdwg.org/dwc/terms/"><d:eventDate>2024</d:eventDate></rdf:Description>'))).toBe(true)
    expect(xmpHasLocation(bytes('<rdf:Description xmlns:exif="http://ns.adobe.com/exif/1.0/" exif:ExposureTime="1/60"/>'))).toBe(false)
  })

  test("free text names a place or a position", () => {
    expect(["40.4461, -79.9822", "40 26 46.14 N", "Taken at 40°26'N", "Pittsburgh City Hall", "GPS on"].every(textHasLocation)).toBe(true)
    expect(["hello", "Shot on iPhone", "Created with GIMP", "2024:01:02 10:11:12", "f/2.8 1/125 ISO 100"].some(textHasLocation)).toBe(false)
  })

  test("inspect finds location past its tag cap through the relay's own check", () => {
    const packet = bytes(`<x:xmpmeta><rdf:RDF><rdf:Description>${"<dc:x/>".repeat(21_000)}<dc:y exif:GPSLatitude="40,26.769N"/></rdf:Description></rdf:RDF></x:xmpmeta>`)
    expect(inspect(F.png({ extra: [F.pngItxt("XML:com.adobe.xmp", packet)] })).hasLocation).toBe(true)
  })
})

describe("JPEG allow-list", () => {
  const J = (...segs: Uint8Array[]): Uint8Array => F.jpeg({ before: [F.JFIF_APP0, ...segs] })

  test("JFIF, Adobe, ICC, EXIF, XMP, Photoshop and a plain comment are kept", () => {
    expectKept(J(F.JPEG_ADOBE, F.JPEG_ICC, F.jpegExif(F.tiff()), F.jpegXmp(F.xmpPacket()), F.jpegPhotoshop([[0x0404, F.IPTC_PLAIN]]), F.JPEG_COMMENT))
  })

  test("every other APPn goes, signature or not: MPF, GoPro, Ducky, JUMBF, an old Photoshop header, Exif in another case", () => {
    // MPF only indexes the pictures after EOI, which every mode drops: inspect names it, not as location.
    const mpf = J(F.JPEG_MPF)
    expect(validate(mpf)).toBe("metadata forbidden")
    expect(inspect(mpf).hasLocation).toBe(false)
    expect(keep(mpf)).toEqual(J())
    for (const seg of [
      F.jpegApp(0xe6, bytes("GoPro\0", new Uint8Array(8))),
      F.jpegApp(0xec, bytes("Ducky", [0, 1, 0, 4, 0, 0, 0, 60])),
      F.jpegApp(0xeb, bytes("JP", [0, 1], u32be(1), new Uint8Array(8))),
      F.jpegApp(0xed, bytes("Adobe_Photoshop2.5:", new Uint8Array(8))),
      F.jpegApp(0xe1, F.bytes("EXIF\0\0", F.tiff())),
      F.jpegApp(0xe2, bytes("FPXR\0", new Uint8Array(8))),
    ]) {
      expectDropped(J(seg), J())
    }
  })

  test("a comment that names a place goes", () => {
    expectDropped(J(F.jpegApp(0xfe, "Taken at 40.4461, -79.9822")), J())
  })
})

describe("PNG allow-list", () => {
  test("numeric chunks, iCCP, iDOT, eXIf and plain text are kept", () => {
    expectKept(
      F.png({
        extra: [F.PNG_ICCP, F.PNG_PHYS, F.PNG_TIME, F.pngChunk("iDOT", new Uint8Array(28)), F.pngChunk("eXIf", F.tiff()), F.pngChunk("tEXt", bytes("Software\0GIMP"))],
      })
    )
  })

  test("unknown chunks, compressed text and text that names a place go", () => {
    for (const chunk of [
      F.pngChunk("caBX", new Uint8Array(8)),
      F.pngChunk("zxIf", new Uint8Array(8)),
      F.pngChunk("vpAg", new Uint8Array(9)),
      F.pngChunk("zTXt", bytes("Comment\0\0", [0x78, 0x9c, 0x03, 0x00])),
      F.pngChunk("tEXt", bytes("GPSLatitude\0", "40 26 46.14 N")),
      F.pngChunk("tEXt", bytes("Comment\0", "home, 40.4461, -79.9822")),
    ]) {
      expectDropped(F.png({ extra: [chunk] }))
    }
  })
})

describe("WebP and GIF allow-lists", () => {
  test("WebP keeps image chunks, ICCP, EXIF and XMP; drops the rest", () => {
    expectKept(F.webpExtended(0x2c, [F.riffChunk("ICCP", new Uint8Array(8)), F.riffChunk("EXIF", F.tiff()), F.riffChunk("XMP ", F.xmpPacket())]))
    for (const kind of ["C2PA", "XMP\0", "exif", "LIST", "ZZZZ"]) expectDropped(F.webpExtended(0x10, [F.riffChunk(kind, new Uint8Array(8))]))
  })

  test("GIF keeps loop, comment and XMP extensions; drops other application extensions", () => {
    expectKept(F.cameraGif())
    expectDropped(F.gif({ ext: [bytes([0x21, 0xff, 0x0b], "C2PA_GIF\x01\0\0", [3, 1, 2, 3, 0])] }), F.gif({ ext: [] }))
    expectDropped(F.gif({ ext: [bytes([0x21, 0xfe, 0x0f], "Pittsburgh City", [0])] }), F.gif({ ext: [] }))
  })
})

describe("EXIF walk", () => {
  /** A big-endian TIFF: IFD0 with `entries` (each 12 bytes, values inline), then `tail` at offset 8 + 2 + 12n + 4. */
  const tiffWith = (entries: number[][], tail: number[] = []): Uint8Array =>
    bytes([0x4d, 0x4d, 0, 0x2a], u32be(8), u16be(entries.length), ...entries.map((e) => e), u32be(0), tail)
  const entry = (tag: number, type: number, count: number, value: number[]): number[] => [...u16be(tag), ...u16be(type), ...u32be(count), ...value]
  /** A GPS IFD with one entry, GPSLatitudeRef "N". */
  const GPS = [...u16be(1), ...entry(1, 2, 2, [0x4e, 0, 0, 0]), ...u32be(0)]

  test("GlobalParametersIFD (0x0190) is walked like the Exif IFD", () => {
    // IFD0 (1 entry) at 8, GlobalParameters IFD at 26 holding a GPS pointer to 44.
    const t = tiffWith([entry(0x0190, 4, 1, u32be(26))], [...u16be(1), ...entry(0x8825, 4, 1, u32be(44)), ...u32be(0), ...GPS])
    const file = F.jpeg({ before: [F.JFIF_APP0, F.jpegExif(t)] })
    // Outside the allow-list: refused unread, removed by the rebuild.
    expect(validate(file)).toBe("metadata forbidden")
    const out = keep(file)
    expect(validate(out)).toBe("ok")
  })

  test("sub-directories this walk does not parse make the block malformed", () => {
    for (const tag of [0x8290, 0xfe00, 0xc6f5, 0xc51b, 0xcd41, 0x8568]) {
      const file = F.jpeg({ before: [F.JFIF_APP0, F.jpegExif(tiffWith([entry(tag, 4, 1, u32be(0))]))] })
      expect([tag, validate(file)]).toEqual([tag, "metadata forbidden"])
      expect(validate(keep(file))).toBe("ok")
    }
  })

  test("a thumbnail pointer that is not one LONG is malformed", () => {
    const file = F.jpeg({ before: [F.JFIF_APP0, F.jpegExif(tiffWith([entry(0x0201, 4, 2, u32be(0)), entry(0x0202, 4, 1, u32be(0))]))] })
    expect(validate(file)).toBe("metadata forbidden")
  })
})

describe("exhaustion", () => {
  /** IFD0 with `n` SubIFDs entries, each `count` LONGs, all pointing back at IFD0. */
  const subIfdBomb = (n: number, count: number): Uint8Array => {
    const valAt = 8 + 2 + 12 * n + 4
    const out = new Uint8Array(valAt + 4 * count)
    out.set([0x4d, 0x4d, 0, 0x2a, 0, 0, 0, 8, ...u16be(n)])
    for (let i = 0; i < n; i++) out.set([...u16be(0x014a), 0, 4, ...u32be(count), ...u32be(valAt)], 10 + 12 * i)
    for (let k = 0; k < count; k++) out.set(u32be(8), valAt + 4 * k)
    return out
  }

  /** Every entry point: fails only with a MediaError, fast. */
  const bounded = (file: Uint8Array, ms: number): void => {
    const started = performance.now()
    expect(typeof validate(file)).toBe("string")
    const out = Effect.runSync(Effect.result(sanitize(file, { mode: "keep" })))
    if (out._tag === "Success" && out.success.kind === "clean") expect(validate(out.success.bytes)).toBe("ok")
    Effect.runSync(Effect.result(sanitize(file, { mode: "strip" })))
    inspect(file)
    expect(performance.now() - started).toBeLessThan(ms)
  }

  test("a SubIFDs fan-out bomb is refused at once, in every mode", () => {
    bounded(F.png({ extra: [F.pngChunk("eXIf", subIfdBomb(1000, 12_000))] }), 2_000)
    bounded(F.png({ extra: [F.pngChunk("eXIf", subIfdBomb(2000, 200_000))] }), 2_000)
    bounded(F.jpeg({ before: [F.JFIF_APP0, F.jpegExif(subIfdBomb(1000, 1_000))] }), 2_000)
  })

  test("XMP attribute scans stay linear on hostile text", () => {
    const n = 2 * 1024 * 1024
    for (const body of ['a="'.repeat(n / 3), "=".repeat(n), "<a ".repeat(n / 3), "x".repeat(n) + '="1"', `<a b="${"<c ".repeat(n / 3)}`]) {
      bounded(F.png({ extra: [F.pngItxt("XML:com.adobe.xmp", bytes(`<x:xmpmeta>${body}</x:xmpmeta>`))] }), 8_000)
    }
  })
})

describe("ordinary camera files keep their non-location metadata", () => {
  const labels = (b: Uint8Array): string[] => inspect(b).items.map((i) => i.label)

  test.each([
    ["jpeg", F.cameraJpeg({ gps: true })],
    ["png", F.cameraPng({ gps: true })],
    ["webp", F.cameraWebp({ gps: true })],
  ])("%s: everything but location survives", (_name, file) => {
    expect(inspect(file).hasLocation).toBe(true)
    const out = keep(file)
    expect(validate(out)).toBe("ok")
    expect(inspect(out).hasLocation).toBe(false)
    const before = inspect(file).items.filter((i) => i.category !== "location")
    expect(inspect(out).items).toEqual(before)
    for (const label of ["Camera make", "Camera model"]) expect(labels(out)).toContain(label)
  })

  test("the existing corpus without location still passes keep unchanged", () => {
    for (const [name, file, located] of F.metadataCorpus()) {
      if (located !== false) continue
      expect([name, validate(file)]).toEqual([name, "ok"])
      expect([name, keep(file).length]).toEqual([name, file.length])
    }
  })
})
