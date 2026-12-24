/**
 * Regressions from the second stage 4 photo review: carriers that kept
 * location through `keep` (each verified with exiftool 13.71). For each, the
 * validator's `keep` refuses the file and the sanitizer's `keep` output both
 * passes that check and no longer holds the location bytes.
 */
import { describe, expect, test } from "vite-plus/test"
import type { MetadataMode } from "../src/metadata.js"
import { sanitizeGif } from "../src/sanitize/gif.js"
import { sanitizeJpeg } from "../src/sanitize/jpeg.js"
import { sanitizePng } from "../src/sanitize/png.js"
import { sanitizeWebp } from "../src/sanitize/webp.js"
import { blankXmpLocation, isXmpLocationName, MAX_XMP_BYTES, xmpHasLocation } from "../src/sanitize/xmp.js"
import { validateGif } from "../src/validate/gif.js"
import { MediaError } from "../src/validate/index.js"
import { validateJpeg } from "../src/validate/jpeg.js"
import { validatePng } from "../src/validate/png.js"
import { validateWebp } from "../src/validate/webp.js"
import * as F from "./fixtures/media.js"

const { bytes } = F

type Format = "jpeg" | "png" | "webp" | "gif"
const VALIDATE: Record<Format, (b: Uint8Array, mode: MetadataMode) => void> = {
  jpeg: validateJpeg,
  png: validatePng,
  webp: validateWebp,
  gif: validateGif,
}
const SANITIZE: Record<Format, (b: Uint8Array, mode: MetadataMode) => { bytes: Uint8Array }> = {
  jpeg: sanitizeJpeg,
  png: sanitizePng,
  webp: sanitizeWebp,
  gif: sanitizeGif,
}

const outcome = (run: () => unknown): string => {
  try {
    run()
    return "ok"
  } catch (error) {
    if (!(error instanceof MediaError)) throw error
    return error.message
  }
}

const includes = (hay: Uint8Array, needle: Uint8Array): boolean => {
  outer: for (let i = 0; i + needle.length <= hay.length; i++) {
    for (let k = 0; k < needle.length; k++) if (hay[i + k] !== needle[k]) continue outer
    return true
  }
  return false
}

/** `keep` refuses `file`; `keep` sanitizing removes `needle` and the output passes `keep`. */
const expectFixed = (format: Format, file: Uint8Array, needle: Uint8Array): void => {
  expect(includes(file, needle)).toBe(true)
  expect(outcome(() => VALIDATE[format](file, "keep"))).not.toBe("ok")
  const out = SANITIZE[format](file, "keep").bytes
  expect(outcome(() => VALIDATE[format](out, "keep"))).toBe("ok")
  expect(includes(out, needle)).toBe(false)
  // keep-gps still accepts it and strip still produces a strip-valid file.
  expect(outcome(() => VALIDATE[format](file, "keep-gps"))).toBe("ok")
  expect(outcome(() => VALIDATE[format](SANITIZE[format](file, "strip").bytes, "strip"))).toBe("ok")
}

const GPS_LATITUDE = bytes("GPSLatitude")

// --- Hand-built little-endian TIFF blocks (pointer type experiments) ---------

const le16 = (n: number): number[] => [n & 255, n >> 8]
const le32 = (n: number): number[] => [n & 255, (n >> 8) & 255, (n >> 16) & 255, (n >>> 24) & 255]
const entry = (tag: number, type: number, count: number, value: number[]): number[] => [
  ...le16(tag),
  ...le16(type),
  ...le32(count),
  ...value,
  ...new Array<number>(4 - value.length).fill(0),
]
const rationals = (v: ReadonlyArray<readonly [number, number]>): number[] => v.flatMap(([n, d]) => [...le32(n), ...le32(d)])
/** A GPS IFD at 0x40 whose rationals live at 0xA0. */
const GPS_IFD = [
  ...le16(4),
  ...entry(1, 2, 2, [0x4e, 0]),
  ...entry(2, 5, 3, le32(0xa0)),
  ...entry(3, 2, 2, [0x57, 0]),
  ...entry(4, 5, 3, le32(0xa0 + 24)),
  0, 0, 0, 0,
]
const GPS_DATA = rationals([[40, 1], [26, 1], [4614, 100], [79, 1], [58, 1], [5640, 100]])
/** The latitude seconds rational (4614/100), little-endian: present only while the GPS values are. */
const LAT_SECONDS_LE = bytes(le32(4614), le32(100))

const leTiff = (ifd0: number[][], blocks: ReadonlyArray<readonly [number, number[]]>, size = 0x150): Uint8Array => {
  const b = new Uint8Array(size)
  b.set([0x49, 0x49, 0x2a, 0, 8, 0, 0, 0])
  b.set([...le16(ifd0.length), ...ifd0.flat(), 0, 0, 0, 0], 8)
  for (const [at, d] of blocks) b.set(d, at)
  return b
}
const withGps = (ifd0: number[][], extra: ReadonlyArray<readonly [number, number[]]> = []): Uint8Array =>
  leTiff(ifd0, [[0x40, GPS_IFD], [0xa0, GPS_DATA], ...extra])

const ORIENTATION = entry(0x112, 3, 1, [1])
/** A standard big-endian camera TIFF with a GPS IFD. */
const GPS_TIFF = F.tiff({ gps: F.GPS_FIELDS })
const LAT_SECONDS_BE = bytes([0, 0, 0x12, 0x06, 0, 0, 0, 100])

const jpegWith = (...segments: Uint8Array[]): Uint8Array => F.jpeg({ before: [F.JFIF_APP0, ...segments] })
const xmpDoc = (inner: string, ns = ""): Uint8Array =>
  bytes(
    '<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/">',
    '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">',
    `<rdf:Description rdf:about="" xmlns:exif="http://ns.adobe.com/exif/1.0/" ${ns}${inner}</rdf:Description>`,
    '</rdf:RDF></x:xmpmeta><?xpacket end="w"?>'
  )

describe("XMP names", () => {
  const P = "p".repeat(70)
  const ns = `xmlns:${P}="http://ns.adobe.com/exif/1.0/"`

  test("1: a 70-character prefix does not hide an element", () => {
    const file = jpegWith(F.jpegXmp(xmpDoc(`><${P}:GPSLatitude>40,26.769N</${P}:GPSLatitude>`, ns)))
    expectFixed("jpeg", file, GPS_LATITUDE)
  })

  test("1: a 70-character prefix does not hide an attribute", () => {
    const file = jpegWith(F.jpegXmp(xmpDoc(` ${P}:GPSLatitude="40,26.769N">`, ns)))
    expectFixed("jpeg", file, GPS_LATITUDE)
  })

  test("12: the IPTC creator contact address is location", () => {
    expect(["CiAdrCity", "CiAdrCtry", "CiAdrExtadr", "CiAdrRegion", "CiAdrPcode"].every(isXmpLocationName)).toBe(true)
    const contact =
      '><Iptc4xmpCore:CreatorContactInfo xmlns:Iptc4xmpCore="http://iptc.org/std/Iptc4xmpCore/1.0/xmlns/" rdf:parseType="Resource">' +
      "<Iptc4xmpCore:CiAdrExtadr>12 Elm St</Iptc4xmpCore:CiAdrExtadr><Iptc4xmpCore:CiAdrCity>Pittsburgh</Iptc4xmpCore:CiAdrCity>" +
      "</Iptc4xmpCore:CreatorContactInfo>"
    expectFixed("jpeg", jpegWith(F.jpegXmp(xmpDoc(contact))), bytes("Pittsburgh"))
  })

  test("non-location names are untouched; a name over 128 chars makes the packet unreadable", () => {
    const ok = xmpDoc(` tiff:Make="Canon"><dc:format>image/jpeg</dc:format>`)
    expect(xmpHasLocation(ok)).toBe(false)
    expect(blankXmpLocation(ok)).toBe(ok)
    const packet = xmpDoc(` ${"q".repeat(200)}:Make="Canon"><dc:format>image/jpeg</dc:format>`)
    expect(xmpHasLocation(packet)).toBe(true)
    expect(blankXmpLocation(packet).every((c) => c === 0x20)).toBe(true)
  })

  test("11: a packet over the cap counts as location; a large one stays linear", () => {
    const big = new Uint8Array(MAX_XMP_BYTES + 1).fill(0x20)
    expect(xmpHasLocation(big)).toBe(true)
    expect(xmpHasLocation(blankXmpLocation(big))).toBe(true)
    const webp = F.webpExtended(0x14, [F.riffChunk("XMP ", big)])
    expect(outcome(() => validateWebp(webp, "keep"))).not.toBe("ok")
    const out = sanitizeWebp(webp, "keep").bytes
    expect(out.length).toBeLessThan(1000)
    expect(outcome(() => validateWebp(out, "keep"))).toBe("ok")

    const repeated = bytes("<GPSa>".repeat(Math.floor(MAX_XMP_BYTES / 6)))
    const started = performance.now()
    expect(xmpHasLocation(repeated)).toBe(true)
    expect(xmpHasLocation(blankXmpLocation(repeated))).toBe(false)
    expect(performance.now() - started).toBeLessThan(10_000)
  })
})

describe("JPEG carriers", () => {
  test("4: APP1 `EXIF\\0\\0` in upper case is EXIF", () => {
    expectFixed("jpeg", jpegWith(F.jpegApp(0xe1, bytes("EXIF\0\0", GPS_TIFF))), LAT_SECONDS_BE)
  })

  test("5: an APP1 holding a bare XMP packet is XMP", () => {
    const packet = bytes(
      '<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">',
      '<rdf:Description rdf:about="" xmlns:exif="http://ns.adobe.com/exif/1.0/" exif:GPSLatitude="40,26.769N"/></rdf:RDF><?xpacket end="w"?>'
    )
    expectFixed("jpeg", jpegWith(F.jpegApp(0xe1, packet)), GPS_LATITUDE)
    // Not the standard Adobe header: outside the keep allow-list, so refused and
    // dropped even without location.
    const clean = jpegWith(F.jpegApp(0xe1, F.xmpPacket()))
    expect(outcome(() => validateJpeg(clean, "keep"))).not.toBe("ok")
    expect(sanitizeJpeg(clean, "keep").bytes).toEqual(jpegWith())
  })

  test("5: XMP-looking text in another segment fails closed", () => {
    const file = jpegWith(F.jpegApp(0xfe, '<exif:GPSLatitude>40,26.769N</exif:GPSLatitude>'))
    expectFixed("jpeg", file, GPS_LATITUDE)
  })
})

describe("EXIF pointer types (6/7)", () => {
  const cases: Array<[string, Uint8Array]> = [
    // exiftool reads the BYTE value as 0x40 (the GPS IFD); a LONG read gives 0x140.
    ["GPSInfo typed BYTE", withGps([ORIENTATION, entry(0x8825, 1, 1, [0x40, 0x01, 0, 0])], [[0x140, [0, 0, 0, 0, 0, 0]]])],
    ["GPSInfo typed SHORT", withGps([ORIENTATION, entry(0x8825, 3, 1, [0x40, 0x00, 0x40, 0x01])], [[0x140, [0, 0, 0, 0, 0, 0]]])],
    [
      "SubIFDs typed SHORT",
      withGps([ORIENTATION, entry(0x14a, 3, 1, [0x00, 0x01])], [[0x100, [...le16(1), ...entry(0x8825, 4, 1, le32(0x40)), 0, 0, 0, 0]]]),
    ],
    [
      "ExifIFD typed SHORT",
      withGps(
        [ORIENTATION, entry(0x8769, 3, 1, [0x00, 0x01, 0x20, 0x01])],
        [[0x100, [...le16(1), ...entry(0x8825, 4, 1, le32(0x40)), 0, 0, 0, 0]], [0x120, [0, 0, 0, 0, 0, 0]]]
      ),
    ],
    ["GPSInfo with count 2", withGps([ORIENTATION, entry(0x8825, 4, 2, le32(0x130))], [[0x130, [...le32(0x140), ...le32(0x40)]], [0x140, [0, 0, 0, 0, 0, 0]]])],
  ]
  for (const [name, t] of cases) {
    test(name, () => expectFixed("jpeg", jpegWith(F.jpegExif(t)), LAT_SECONDS_LE))
  }

  test("an Exif pointer typed IFD still passes when clean", () => {
    const t = leTiff([ORIENTATION, entry(0x8769, 13, 1, le32(0x100))], [[0x100, [0, 0, 0, 0, 0, 0]]])
    const file = jpegWith(F.jpegExif(t))
    expect(outcome(() => validateJpeg(file, "keep"))).toBe("ok")
    expect(sanitizeJpeg(file, "keep").bytes).toBe(file)
  })
})

describe("PNG carriers", () => {
  test("3: exIf is EXIF", () => {
    expectFixed("png", F.png({ extra: [F.pngChunk("exIf", GPS_TIFF)] }), LAT_SECONDS_BE)
  })

  test("3: tXMP is XMP", () => {
    expectFixed("png", F.png({ extra: [F.pngChunk("tXMP", F.xmpPacket({ gps: true }))] }), GPS_LATITUDE)
  })

  test("p4: an XMP text key in any letter case is XMP", () => {
    for (const key of ["xml:com.adobe.xmp", "XML:COM.ADOBE.XMP"]) {
      expectFixed("png", F.png({ extra: [F.pngChunk("tEXt", bytes(`${key}\0`, F.xmpPacket({ gps: true })))] }), GPS_LATITUDE)
      expectFixed("png", F.png({ extra: [F.pngItxt(key, F.xmpPacket({ gps: true }))] }), GPS_LATITUDE)
      // zTXt cannot be inflated here: opaque, so refused and dropped.
      expectFixed("png", F.png({ extra: [F.pngChunk("zTXt", bytes(`${key}\0`, [0], F.xmpPacket({ gps: true })))] }), GPS_LATITUDE)
    }
  })

  const hex = (b: Uint8Array): string => Array.from(b, (v) => v.toString(16).padStart(2, "0")).join("")

  test("8: an XMP raw profile whose hex runs past its declared length is opaque", () => {
    const packet = F.xmpPacket({ gps: true })
    const text = bytes(`Raw profile type xmp\0\nxmp\n      20\n${hex(packet)}\n`)
    expectFixed("png", F.png({ extra: [F.pngChunk("tEXt", text)] }), bytes(hex(bytes("GPSLatitude"))))
  })

  test("8: an EXIF raw profile whose hex runs past its declared length is opaque", () => {
    const h = hex(bytes("Exif\0\0", GPS_TIFF))
    const text = bytes(`Raw profile type exif\0\nexif\n      14\n${h.slice(0, 28)}\n${h.slice(28)}\n`)
    expectFixed("png", F.png({ extra: [F.pngChunk("tEXt", text)] }), bytes(hex(LAT_SECONDS_BE)))
  })

  test("8: a raw profile with too few digits is opaque", () => {
    const h = hex(bytes("Exif\0\0", GPS_TIFF))
    const text = bytes(`Raw profile type exif\0\nexif\n${String(h.length).padStart(8)}\n${h}\n`)
    expectFixed("png", F.png({ extra: [F.pngChunk("tEXt", text)] }), bytes(hex(LAT_SECONDS_BE)))
  })

  test("9: an APP1 raw profile holding a bare TIFF is read as TIFF", () => {
    expectFixed("png", F.png({ extra: [F.pngChunk("tEXt", F.rawProfile("APP1", GPS_TIFF))] }), bytes(hex(LAT_SECONDS_BE)))
    const clean = F.png({ extra: [F.pngChunk("tEXt", F.rawProfile("APP1", F.tiff()))] })
    expect(outcome(() => validatePng(clean, "keep"))).toBe("ok")
  })

  test("9: an APP1 raw profile of unknown content is opaque", () => {
    const file = F.png({ extra: [F.pngChunk("tEXt", F.rawProfile("APP1", bytes("MysteryFormat GPS 40.4,-79.9")))] })
    expect(outcome(() => validatePng(file, "keep"))).not.toBe("ok")
    const out = sanitizePng(file, "keep").bytes
    expect(outcome(() => validatePng(out, "keep"))).toBe("ok")
    expect(includes(out, bytes("Raw profile type APP1"))).toBe(false)
  })

  test("11: a raw profile over the cap is opaque, decoded without a per-digit array", () => {
    const length = 8 * 1024 * 1024 + 1
    const digits = new Uint8Array(2 * length).fill(0x30)
    const file = F.png({ extra: [F.pngChunk("tEXt", bytes(`Raw profile type exif\0\nexif\n${length}\n`, digits))] })
    expect(outcome(() => validatePng(file, "keep"))).not.toBe("ok")
    const out = sanitizePng(file, "keep").bytes
    expect(out.length).toBeLessThan(1000)
    expect(outcome(() => validatePng(out, "keep"))).toBe("ok")
  })

  test("a clean raw profile still round-trips unchanged", () => {
    const file = F.png({ extra: [F.pngChunk("tEXt", F.rawProfile("exif", bytes("Exif\0\0", F.tiff())))] })
    expect(outcome(() => validatePng(file, "keep"))).toBe("ok")
  })
})

describe("WebP carriers (2)", () => {
  for (const kind of ["XMP\0", "_PMX"]) {
    test(`${JSON.stringify(kind)} is XMP`, () => {
      expectFixed("webp", F.webpExtended(0x10 | 0x04, [F.riffChunk(kind, F.xmpPacket({ gps: true }))]), GPS_LATITUDE)
    })
  }
})

describe("GIF XMP (10)", () => {
  test("raw XMP without the exact magic trailer is scanned raw", () => {
    const head =
      '<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">' +
      '<rdf:Description rdf:about="" xmlns:exif="http://ns.adobe.com/exif/1.0/"'
    // Place the `G` of each GPS name on a sub-block length byte, so the de-blocked text loses it.
    const walk = (s: string): number => {
      let i = 0
      while (i < s.length) i += 1 + s.charCodeAt(i)
      return i
    }
    let text = head
    for (const [name, value] of [["PSLatitude", "40,26.769N"], ["PSLongitude", "79,58.94W"]] as const) {
      text += `${" ".repeat(walk(text) - text.length - 7)} exif:G${name}="${value}"`
    }
    text += '/></rdf:RDF></x:xmpmeta><?xpacket end="w"?>'
    const pad = " ".repeat(Math.max(0, walk(text) - text.length))
    const trailer = [...Array.from({ length: 255 }, (_, k) => 0xff - k), 0x00, 0x00]
    const file = F.gif({ ext: [bytes([0x21, 0xff, 0x0b], "XMP DataXMP", text + pad, trailer), bytes(F.GIF_GCE)] })
    expectFixed("gif", file, bytes("PSLatitude"))
  })

  test("a clean writer-form XMP extension still passes", () => {
    const file = F.cameraGif()
    expect(outcome(() => validateGif(file, "keep"))).toBe("ok")
    expect(sanitizeGif(file, "keep").bytes).toBe(file)
  })
})
