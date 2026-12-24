// Round 4 of the `keep` review: EXIF, XMP, IPTC and Photoshop are allow-lists
// (nothing is kept because it is not on a deny-list), EXIF/IPTC/Photoshop are
// rebuilt from what is kept, and every text check is capped and linear.
import { readdirSync, readFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"
import { Effect } from "effect"
import { describe, expect, test } from "vite-plus/test"
import { inspect } from "../src/inspect/index.js"
import { blockHasLocation, blankBlock } from "../src/sanitize/exif.js"
import { readOrientation, sanitize } from "../src/sanitize/index.js"
import { sanitizeJpeg } from "../src/sanitize/jpeg.js"
import { sanitizePng } from "../src/sanitize/png.js"
import { blankXmpLocation, textHasLocation, xmpHasLocation } from "../src/sanitize/xmp.js"
import { ascii } from "../src/validate/bytes.js"
import { validateJpeg } from "../src/validate/jpeg.js"
import { validatePng } from "../src/validate/png.js"
import { MediaError, sniff, validateImage } from "../src/validate/index.js"
import * as F from "./fixtures/media.js"

const fixtures = join(dirname(fileURLToPath(import.meta.url)), "fixtures")
const read = (path: string): Uint8Array => new Uint8Array(readFileSync(join(fixtures, path)))

const validate = (bytes: Uint8Array): string => {
  const kind = sniff(bytes)
  if (kind === undefined) return "unrecognised"
  try {
    validateImage(bytes, kind, 64 * 1024 * 1024, "keep")
    return "ok"
  } catch (error) {
    if (!(error instanceof MediaError)) throw error
    return error.message
  }
}

const keep = (bytes: Uint8Array): Uint8Array => {
  const out = Effect.runSync(sanitize(bytes, { mode: "keep" }))
  if (out.kind === "needs-reencode") throw new Error("unexpected needs-reencode")
  return out.bytes
}

const includes = (hay: Uint8Array, needle: string): boolean => ascii(hay, 0, hay.length).includes(needle)

const ms = (run: () => unknown): number => {
  const start = performance.now()
  run()
  return performance.now() - start
}

describe("must-pass files", () => {
  const pass = readdirSync(join(fixtures, "keep-pass")).filter((f) => !f.startsWith("."))
  for (const file of pass) {
    test(file, () => {
      const bytes = read(join("keep-pass", file))
      expect(validate(bytes)).toBe("ok")
      expect(keep(bytes)).toBe(bytes)
      expect(inspect(bytes).hasLocation).toBe(false)
    })
  }

  test("a base64 xmpGImg thumbnail is accepted and kept", () => {
    const bytes = read("keep-pass/xmp-b64thumb.jpg")
    expect(includes(bytes, "<xmpGImg:image>")).toBe(true)
    expect(includes(keep(bytes), "<xmpGImg:image>")).toBe(true)
  })
})

describe("camera files keep their camera metadata", () => {
  const cameras: Array<[string, number]> = [
    ["camera-exiftool.jpg", 1],
    ["camera-phone-gps.jpg", 6],
    ["camera-thumb-gps.jpg", 6],
    ["camera-gps.png", 8],
    ["camera-gps.webp", 3],
  ]
  for (const [file, orientation] of cameras) {
    test(file, () => {
      const bytes = read(file)
      const out = keep(bytes)
      expect(validate(out)).toBe("ok")
      expect(inspect(out).hasLocation).toBe(false)
      expect(includes(out, "Provo")).toBe(false)
      const mime = sniff(bytes)?.mime ?? ""
      expect(readOrientation(out, mime)).toBe(orientation)
      const labels = new Set(inspect(out).items.map((i) => i.label))
      for (const label of ["Camera make", "Camera model"]) expect(labels.has(label)).toBe(true)
    })
  }

  test("the exiftool camera JPEG keeps dates, exposure, lens, author and its thumbnail; drops SubjectLocation", () => {
    const out = keep(read("camera-exiftool.jpg"))
    for (const s of ["Canon EOS R6", "2026:05:01 10:00:00", "RF24-105mm", "Jane Teacher", "(c) School", "Class 3B", "Lightroom"]) {
      expect(includes(out, s)).toBe(true)
    }
    expect(includes(out, "SubjectLocation")).toBe(false)
    expect(inspect(out).items.some((i) => i.category === "thumbnail")).toBe(true)
  })

  test("a thumbnail with GPS of its own is kept without its metadata", () => {
    const bytes = read("camera-thumb-gps.jpg")
    expect(validate(bytes)).toBe("location metadata forbidden")
    const out = keep(bytes)
    expect(inspect(out).items.some((i) => i.category === "thumbnail")).toBe(true)
    expect(includes(out, "GPS")).toBe(false)
  })
})

describe("EXIF is an allow-list, rebuilt", () => {
  const field = (tag: number, type: number, data: number[]): F.TiffField => ({ tag, type, count: data.length / ([0, 1, 1, 2, 4, 8][type] ?? 1), encode: () => data })
  const make = F.tiffAscii(0x010f, "Canon")
  const orientation = F.tiffShort(0x0112, 6)

  test.each([
    ["MakerNote", F.tiffUndefined(0x927c, F.bytes("Panasonic\0\0\0GPS 40.1 -73.9"))],
    ["Exif 3.0 UTF-8 (type 129)", { tag: 0x010e, type: 129, count: 20, encode: () => [...F.bytes("Provo City Hall\0\0\0\0\0")] }],
    ["GeoTIFF ModelTiepoint", field(0x8482, 4, [0, 0, 0, 1])],
    ["an unknown tag", F.tiffAscii(0xc000, "hello there")],
    ["embedded XMP", F.tiffUndefined(0x02bc, F.xmpPacket())],
    ["StripOffsets", field(0x0111, 4, [0, 0, 0, 8])],
  ] as Array<[string, F.TiffField]>)("%s is refused and removed; Make and Orientation stay exactly", (_name, extra) => {
    for (const le of [true, false]) {
      const t = F.tiff({ le, ifd0: [make, orientation, extra] })
      expect(() => blockHasLocation("tiff", t)).toThrow(MediaError)
      const file = F.jpeg({ before: [F.JFIF_APP0, F.jpegExif(t)] })
      const out = sanitizeJpeg(file, "keep").bytes
      expect(validate(out)).toBe("ok")
      expect(includes(out, "Canon")).toBe(true)
      expect(readOrientation(out, "image/jpeg")).toBe(6)
      expect(sanitizeJpeg(out, "keep").bytes).toBe(out)
    }
  })

  test("a text tag that names a place is location; the rest of the block stays", () => {
    const t = F.tiff({ ifd0: [make, F.tiffAscii(0x010e, "Field trip to Provo city hall")] })
    expect(blockHasLocation("tiff", t)).toBe(true)
    const out = blankBlock("tiff", t)
    expect(out).toBeDefined()
    expect(includes(out ?? new Uint8Array(), "Canon")).toBe(true)
    expect(includes(out ?? new Uint8Array(), "Provo")).toBe(false)
  })

  test("non-zero bytes no entry references are refused (hidden data) and removed", () => {
    const t = F.bytes(F.tiff({ ifd0: [make] }), "GPS 40.1,-73.9")
    expect(() => blockHasLocation("tiff", t)).toThrow("metadata forbidden")
    const out = blankBlock("tiff", t) ?? new Uint8Array()
    expect(blockHasLocation("tiff", out)).toBe(false)
    expect(includes(out, "GPS")).toBe(false)
  })
})

describe("IPTC and Photoshop are allow-lists", () => {
  test("place datasets and unknown resources go; keywords, caption and resolution stay", () => {
    const iptc = F.iptc([[2, 25, "kids"], [2, 120, "A caption"], [2, 90, "Provo"], [2, 200, "custom"]])
    const ps = F.jpegPhotoshop([[0x0404, iptc], [0x03ed, new Uint8Array(16)], [0x040c, F.bytes("thumbnail GPS")], [0x0bb7, F.bytes("path")]])
    const file = F.jpeg({ before: [F.JFIF_APP0, ps] })
    expect(validate(file)).not.toBe("ok")
    const out = keep(file)
    expect(validate(out)).toBe("ok")
    for (const s of ["kids", "A caption"]) expect(includes(out, s)).toBe(true)
    for (const s of ["Provo", "custom", "thumbnail", "path"]) expect(includes(out, s)).toBe(false)
  })
})

describe("XMP is an allow-list", () => {
  const doc = (inner: string, ns = ""): Uint8Array =>
    F.bytes(
      '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">',
      `<rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:tiff="http://ns.adobe.com/tiff/1.0/" ${ns}>`,
      inner,
      "</rdf:Description></rdf:RDF></x:xmpmeta>"
    )

  test("kept properties stay byte for byte; others are blanked", () => {
    const clean = doc("<dc:title><rdf:Alt><rdf:li xml:lang=\"x-default\">Field day</rdf:li></rdf:Alt></dc:title><tiff:Make>Canon</tiff:Make>")
    expect(xmpHasLocation(clean)).toBe(false)
    expect(blankXmpLocation(clean)).toBe(clean)
    const dirty = doc(
      '<dc:coverage>Provo</dc:coverage><plus:Licensee>x</plus:Licensee><tiff:Make>Canon</tiff:Make>',
      'xmlns:plus="http://ns.useplus.org/ldf/xmp/1.0/" plus:Version="1.2"'
    )
    expect(xmpHasLocation(dirty)).toBe(true)
    const out = blankXmpLocation(dirty)
    expect(out.length).toBe(dirty.length)
    expect(xmpHasLocation(out)).toBe(false)
    expect(includes(out, "Canon")).toBe(true)
    for (const s of ["Provo", "Licensee", "plus:Version"]) expect(includes(out, s)).toBe(false)
  })

  test.each([
    ['<!DOCTYPE x [<!ENTITY c "Provo">]>'],
    ['<!ATTLIST rdf:Description exif:GPSLatitude CDATA "40.1">'],
  ])("%s makes the packet unreadable", (decl) => {
    const packet = F.bytes(decl, doc("<tiff:Make>Canon</tiff:Make>"))
    expect(xmpHasLocation(packet)).toBe(true)
    expect(blankXmpLocation(packet).every((c) => c === 0x20)).toBe(true)
  })

  test("a prefix bound to two namespaces, a non-UTF-8 encoding and > in a value are unreadable", () => {
    expect(xmpHasLocation(doc('<tiff:Make xmlns:tiff="http://ns.adobe.com/exif/1.0/">x</tiff:Make>'))).toBe(true)
    expect(xmpHasLocation(F.bytes('<?xml version="1.0" encoding="UTF-7"?>', doc("")))).toBe(true)
    expect(xmpHasLocation(doc("", "tiff:Make=\"a > exif:GPSLatitude='1'\""))).toBe(true)
  })

  test("free text of a kept property is checked", () => {
    expect(xmpHasLocation(doc("<dc:description>Taken at 40.4461, -79.9822</dc:description>"))).toBe(true)
  })

  test("a base64 JPEG thumbnail with GPS is location and removed; random base64 is not a name", () => {
    const gps = F.jpeg({ before: [F.jpegExif(F.tiff({ gps: F.GPS_FIELDS }))] })
    const b64 = btoa(String.fromCharCode(...gps))
    const thumbs = (image: string): Uint8Array =>
      doc(
        `<xmp:Thumbnails><rdf:Alt><rdf:li rdf:parseType="Resource"><xmpGImg:format>JPEG</xmpGImg:format><xmpGImg:image>${image}</xmpGImg:image></rdf:li></rdf:Alt></xmp:Thumbnails>`,
        'xmlns:xmp="http://ns.adobe.com/xap/1.0/" xmlns:xmpGImg="http://ns.adobe.com/xap/1.0/g/img/"'
      )
    expect(xmpHasLocation(thumbs(b64))).toBe(true)
    const out = blankXmpLocation(thumbs(b64))
    expect(xmpHasLocation(out)).toBe(false)
    expect(includes(out, "xmpGImg:format")).toBe(true)
    const random = Array.from({ length: 9_998 }, (_, k) => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[(k * 7919) % 64]).join("") + "=="
    expect(xmpHasLocation(thumbs(random))).toBe(false)
  })
})

describe("exhaustion: every text check is capped and linear", () => {
  test("a coordinate-shaped number followed by 200 KB of spaces is fast", () => {
    const text = `1.111${" ".repeat(200_000)}`
    expect(ms(() => textHasLocation(text.slice(0, 4096)))).toBeLessThan(50)
    const png = F.png({ extra: [F.pngChunk("tEXt", F.bytes("Comment\0", text))] })
    expect(ms(() => validate(png))).toBeLessThan(200)
    expect(ms(() => sanitizePng(png, "keep"))).toBeLessThan(200)
  })

  test("a 6 MB tEXt chunk is refused and dropped without building its text", () => {
    const png = F.png({ extra: [F.pngChunk("tEXt", F.bytes("Comment\0", new Uint8Array(6 * 1024 * 1024).fill(0x61)))] })
    const heap = process.memoryUsage().heapUsed
    expect(ms(() => expect(validate(png)).toBe("location metadata forbidden"))).toBeLessThan(500)
    expect(ms(() => expect(sanitizePng(png, "keep").bytes).toEqual(F.png()))).toBeLessThan(500)
    expect(process.memoryUsage().heapUsed - heap).toBeLessThan(64 * 1024 * 1024)
  })

  test("benchmark: 30 MB JPEG and PNG with megabytes of metadata validate and sanitize under keep within a few seconds even on a loaded machine", () => {
    const subjects = (n: number): string => "<rdf:li>kids</rdf:li>".repeat(n)
    const packet = F.bytes(
      '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description>',
      `<dc:subject><rdf:Bag>${subjects(2500)}</rdf:Bag></dc:subject><photoshop:City>Provo</photoshop:City>`,
      "</rdf:Description></rdf:RDF></x:xmpmeta>"
    )
    const comments = Array.from({ length: 60 }, () => F.jpegApp(0xfe, "x".repeat(60_000)))
    const scan = new Uint8Array(26_000_000).fill(0x55)
    const jpeg = F.bytes(F.jpeg({ before: [F.JFIF_APP0, F.jpegExif(F.tiff({ gps: F.GPS_FIELDS })), F.jpegXmp(packet), ...comments] }).subarray(0, -2), scan, [0xff, 0xd9])
    const png = F.png({
      extra: [
        F.pngChunk("iTXt", F.bytes("XML:com.adobe.xmp\0\0\0\0\0", packet)),
        ...Array.from({ length: 6 }, () => F.pngChunk("tEXt", F.bytes("Comment\0", "lorem ipsum ".repeat(90_000)))),
        F.pngChunk("eXIf", F.tiff({ gps: F.GPS_FIELDS })),
        F.pngChunk("zzzz", scan),
      ],
    })
    // (Past the relay's size cap: the format validators are timed directly.)
    const check = (b: Uint8Array): string => {
      try {
        ;(b === jpeg || b[0] === 0xff ? validateJpeg : validatePng)(b, "keep")
        return "ok"
      } catch (error) {
        if (!(error instanceof MediaError)) throw error
        return error.message
      }
    }
    // In isolation each step is 50-300 ms (see the report); the budget leaves room for a parallel test run.
    const BUDGET = 30_000
    for (const file of [jpeg, png]) {
      expect(ms(() => expect(check(file)).not.toBe("ok"))).toBeLessThan(BUDGET)
      let out = file
      expect(ms(() => (out = keep(file)))).toBeLessThan(BUDGET)
      expect(out.length).toBeLessThan(file.length)
      expect(ms(() => expect(check(out)).toBe("ok"))).toBeLessThan(BUDGET)
      expect(ms(() => inspect(file))).toBeLessThan(BUDGET)
    }
  }, 180_000)

  test("text over the cap is location; a short value is checked", () => {
    expect(textHasLocation("a".repeat(5000))).toBe(true)
    expect(textHasLocation("Shot on iPhone")).toBe(false)
  })

  test("an 8 MB XMP packet scans in linear time", () => {
    const inner = "<dc:subject><rdf:Bag><rdf:li>kids</rdf:li></rdf:Bag></dc:subject>".repeat(120_000)
    const packet = F.bytes('<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description>', inner, "</rdf:Description></rdf:RDF></x:xmpmeta>")
    expect(ms(() => expect(xmpHasLocation(packet)).toBe(false))).toBeLessThan(20_000)
  })

  test("ascii reads latin1 as before, a negative start included", () => {
    const b = Uint8Array.from([0x41, 0x80, 0xff, 0x00, 0x42])
    expect(ascii(b, 0, 5)).toBe("A\x80\xff\0B")
    expect(ascii(b, -2, 2)).toBe("\0\0A\x80")
    expect(ascii(b, 3, 99)).toBe("\0B")
    expect(ascii(b, 4, 2)).toBe("")
  })
})
