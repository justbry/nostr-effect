/**
 * Validators under the stage 4 metadata modes: `strip` is Buzz's rule
 * (test/validate.test.ts, parity-tested in the root), `keep` accepts metadata
 * but not location, `keep-gps` accepts both. Structure is checked in every mode.
 */
import { describe, expect, test } from "vite-plus/test"
import type { MetadataMode } from "../src/metadata.js"
import { blockHasLocation } from "../src/sanitize/exif.js"
import { classify, DEFAULT_MAX_UPLOAD_BYTES, MediaError, sniff, validateImage } from "../src/validate/index.js"
import * as F from "./fixtures/media.js"

const MAX = DEFAULT_MAX_UPLOAD_BYTES

const outcome = (run: () => unknown): string | [number, string] => {
  try {
    run()
    return "ok"
  } catch (error) {
    if (!(error instanceof MediaError)) throw error
    return [error.status, error.message]
  }
}

const image = (bytes: Uint8Array, mode: MetadataMode) => {
  const kind = sniff(bytes)
  if (kind === undefined) throw new Error("fixture does not sniff")
  return validateImage(bytes, kind, MAX, mode)
}

const META: [number, string] = [422, "metadata forbidden"]
const LOCATION: [number, string] = [422, "location metadata forbidden"]
const INVALID: [number, string] = [422, "invalid image"]

describe("metadata corpus", () => {
  test.each(F.metadataCorpus())("%s: strip refuses, keep decides on location, keep-gps accepts", (_name, bytes, located) => {
    expect(outcome(() => image(bytes, "strip"))).toEqual(META)
    expect(outcome(() => image(bytes, "keep"))).toEqual(located === "unchecked" ? META : located ? LOCATION : "ok")
    expect(outcome(() => image(bytes, "keep-gps"))).toBe("ok")
  })

  test("the existing corpus decides the same under every mode when it carries no metadata", () => {
    for (const [name, bytes] of F.corpus()) {
      const kind = sniff(bytes)
      if (kind === undefined || !kind.mime.startsWith("image/")) continue
      const strip = outcome(() => image(bytes, "strip"))
      if (strip === "ok") {
        expect([name, outcome(() => image(bytes, "keep"))]).toEqual([name, "ok"])
        expect([name, outcome(() => image(bytes, "keep-gps"))]).toEqual([name, "ok"])
      }
    }
  })

  test("classify passes the mode through", () => {
    expect(outcome(() => classify(F.cameraJpeg(), false, MAX))).toEqual(META)
    expect(classify(F.cameraJpeg(), false, MAX, "keep").extra).toEqual({ dim: "1x1" })
    expect(outcome(() => classify(F.cameraJpeg({ gps: true }), false, MAX, "keep"))).toEqual(LOCATION)
    expect(classify(F.cameraJpeg({ gps: true }), false, MAX, "keep-gps").sniffed.mime).toBe("image/jpeg")
  })
})

describe("structure is still checked in keep modes", () => {
  test.each(["keep", "keep-gps"] as const)("%s: trailing bytes, truncation and the pixel bomb", (mode) => {
    expect(outcome(() => image(F.jpeg({ trailing: F.bytes([0]) }), mode))).toEqual(META)
    expect(outcome(() => image(F.png({ trailing: F.bytes([0]) }), mode))).toEqual(META)
    expect(outcome(() => image(F.gif({ trailing: F.bytes([0]) }), mode))).toEqual(META)
    expect(outcome(() => image(F.riff([F.vp8()], 2), mode))).toEqual(META)
    const j = F.cameraJpeg()
    expect(outcome(() => image(j.subarray(0, j.length - 2), mode))).toEqual(INVALID)
    expect(outcome(() => image(j.subarray(0, 40), mode))).toEqual(INVALID)
    const p = F.cameraPng()
    expect(outcome(() => image(p.subarray(0, p.length - 1), mode))).toEqual(INVALID)
    const g = F.cameraGif()
    expect(outcome(() => image(g.subarray(0, g.length - 1), mode))).toEqual(INVALID)
    expect(outcome(() => image(F.jpeg({ width: 10000, height: 10000 }), mode))).toEqual([413, "image dimensions too large"])
    expect(outcome(() => image(F.webpAnimated([F.vp8(), F.vp8()]), mode))).toEqual(INVALID)
  })

  test("a PNG must still end at IEND", () => {
    const noIend = F.bytes(F.png().subarray(0, F.png().length - 12))
    expect(outcome(() => image(noIend, "keep"))).toEqual(META)
  })

  test("unknown GIF extensions are refused in every mode", () => {
    const odd = F.gif({ ext: [F.bytes([0x21, 0x99, 0x01, 0x00, 0x00])] })
    for (const mode of ["strip", "keep", "keep-gps"] as const) expect(outcome(() => image(odd, mode))).toEqual(META)
  })
})

describe("EXIF GPS", () => {
  test.each([true, false])("le=%s: a GPSInfo pointer is location, even to an empty GPS IFD (allow-list)", (le) => {
    expect(blockHasLocation("tiff", F.tiff({ le, gps: F.GPS_FIELDS }))).toBe(true)
    expect(blockHasLocation("tiff", F.tiff({ le, gps: [] }))).toBe(true)
    expect(blockHasLocation("tiff", F.tiff({ le }))).toBe(false)
    expect(blockHasLocation("exif", F.exifBlock(F.tiff({ le, gps: F.GPS_FIELDS })))).toBe(true)
  })

  test("XMP inside IFD0 (tag 0x02BC) is outside the allow-list", () => {
    const t = F.tiff({ ifd0: [F.tiffAscii(0x010f, "Canon"), F.tiffUndefined(0x02bc, F.xmpPacket({ gps: true }))] })
    expect(() => blockHasLocation("tiff", t)).toThrow("metadata forbidden")
  })

  const malformed: Array<[string, Uint8Array]> = [
    ["bad header", F.bytes("Exif\0\0", "XX", [0, 0x2a, 0, 0, 0, 8])],
    ["no IFD offset", F.bytes("Exif\0\0", [0x4d, 0x4d, 0, 0x2a])],
    ["IFD0 out of bounds", F.bytes("Exif\0\0", [0x4d, 0x4d, 0, 0x2a, 0, 0, 0x10, 0])],
    ["entry table out of bounds", F.bytes("Exif\0\0", [0x4d, 0x4d, 0, 0x2a, 0, 0, 0, 8, 0, 9])],
    // IFD0 whose next pointer points back at itself.
    ["IFD cycle", F.bytes("Exif\0\0", [0x4d, 0x4d, 0, 0x2a, 0, 0, 0, 8, 0, 0, 0, 0, 0, 8])],
    // GPSInfo pointing past the end.
    ["GPS out of bounds", F.bytes("Exif\0\0", [0x4d, 0x4d, 0, 0x2a, 0, 0, 0, 8, 0, 1, 0x88, 0x25, 0, 4, 0, 0, 0, 1, 0, 0, 0xff, 0, 0, 0, 0, 0])],
    // A rational value pointing past the end.
    ["value out of bounds", F.bytes("Exif\0\0", [0x4d, 0x4d, 0, 0x2a, 0, 0, 0, 8, 0, 1, 0x01, 0x1a, 0, 5, 0, 0, 0, 1, 0, 0, 0xff, 0, 0, 0, 0, 0])],
  ]

  test.each(malformed)("malformed EXIF in keep is metadata forbidden: %s", (_name, block) => {
    const bytes = F.jpeg({ before: [F.jpegApp(0xe1, block)] })
    // A GPSInfo tag is location whatever it points at.
    expect(outcome(() => image(bytes, "keep"))).toEqual(_name === "GPS out of bounds" ? LOCATION : META)
    expect(outcome(() => image(bytes, "keep-gps"))).toBe("ok")
  })
})

describe("XMP, IPTC and PNG text", () => {
  test("extended XMP is reassembled across segments", () => {
    const packet = F.xmpPacket({ gps: true })
    const cut = packet.indexOf(0x47) + 2 // inside "GPSLatitude"
    const guid = "0123456789ABCDEF0123456789ABCDEF"
    const split = F.jpeg({
      before: [
        F.jpegXmpExt(guid, packet.length, 0, packet.subarray(0, cut)),
        F.jpegXmpExt(guid, packet.length, cut, packet.subarray(cut)),
      ],
    })
    expect(outcome(() => image(split, "keep"))).toEqual(LOCATION)
    const clean = F.xmpPacket()
    const ok = F.jpeg({ before: [F.jpegXmpExt(guid, clean.length, 0, clean)] })
    expect(outcome(() => image(ok, "keep"))).toBe("ok")
    const bad = F.jpeg({ before: [F.jpegXmpExt(guid, 4, 2, clean)] })
    expect(outcome(() => image(bad, "keep"))).toEqual(META)
  })

  test("IPTC: a place dataset is refused even blank (allow-list); truncated IPTC is malformed", () => {
    const blank = F.iptc([[2, 90, "          "]])
    expect(outcome(() => image(F.jpeg({ before: [F.jpegPhotoshop([[0x0404, blank]])] }), "keep"))).toEqual(LOCATION)
    const ext = F.jpeg({ before: [F.jpegPhotoshop([[0x0404, F.bytes([0x1c, 2, 90, 0, 9, 0x41])]])] })
    expect(outcome(() => image(ext, "keep"))).toEqual(META)
    const viaExif = F.jpeg({ before: [F.jpegPhotoshop([[0x0422, F.tiff({ gps: F.GPS_FIELDS })]])] })
    // EXIF and XMP resources are outside the Photoshop allow-list.
    expect(outcome(() => image(viaExif, "keep"))).toEqual(META)
    const viaXmp = F.jpeg({ before: [F.jpegPhotoshop([[0x0424, F.xmpPacket({ city: true })]])] })
    expect(outcome(() => image(viaXmp, "keep"))).toEqual(META)
  })

  test("PNG raw profiles: APP1 and xmp", () => {
    const app1 = F.png({ extra: [F.pngChunk("tEXt", F.rawProfile("APP1", F.exifBlock(F.tiff({ gps: F.GPS_FIELDS }))))] })
    expect(outcome(() => image(app1, "keep"))).toEqual(LOCATION)
    const xmp = F.png({ extra: [F.pngItxt("Raw profile type xmp", F.rawProfile("xmp", F.xmpPacket({ gps: true })).subarray(21))] })
    expect(outcome(() => image(xmp, "keep"))).toEqual(LOCATION)
    const broken = F.png({ extra: [F.pngChunk("tEXt", F.bytes("Raw profile type exif\0\nexif\n  99\nzz"))] })
    expect(outcome(() => image(broken, "keep"))).toEqual(LOCATION)
  })
})

describe("refuse when unsure (keep)", () => {
  test("an APPn outside the keep allow-list is refused, signature or not; a plain comment is not", () => {
    const hidden = F.jpeg({ before: [F.jpegApp(0xe4, F.bytes("vendor\0", F.exifBlock(F.tiff({ gps: F.GPS_FIELDS }))))] })
    expect(outcome(() => image(hidden, "keep"))).toEqual(META)
    expect(outcome(() => image(hidden, "keep-gps"))).toBe("ok")
    const xmp = F.jpeg({ before: [F.jpegApp(0xe1, F.bytes("XMP\0", F.xmpPacket()))] })
    expect(outcome(() => image(xmp, "keep"))).toEqual(META)
    const vendor = F.jpeg({ before: [F.jpegApp(0xeb, "vendor data")] })
    expect(outcome(() => image(vendor, "keep"))).toEqual(META)
    expect(outcome(() => image(vendor, "keep-gps"))).toBe("ok")
    const plain = F.jpeg({ before: [F.JFIF_APP0, F.JPEG_ADOBE, F.JPEG_COMMENT] })
    expect(outcome(() => image(plain, "keep"))).toBe("ok")
  })

  test("a Motion Photo (an MP4 after EOI) is refused in every mode", () => {
    const motion = F.jpeg({ trailing: F.mp4() })
    for (const mode of ["strip", "keep", "keep-gps"] as const) expect(outcome(() => image(motion, mode))).toEqual(META)
  })
})
