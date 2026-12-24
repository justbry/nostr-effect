/**
 * Regressions from the stage 4 photo review: location bypasses under `keep`
 * (XMP forms, IFDs past IFD0, thumbnails) and two denial-of-service inputs
 * (nested fan-out, extended-XMP allocation). Reproducers a..d of the review,
 * each as a test; the sanitizer's `keep` must clean or drop what the validator refuses.
 */
import { Effect } from "effect"
import { describe, expect, test } from "vite-plus/test"
import type { MetadataMode } from "../src/metadata.js"
import { sanitize } from "../src/sanitize/index.js"
import { blankXmpLocation, xmpHasLocation } from "../src/sanitize/xmp.js"
import { classify, DEFAULT_MAX_UPLOAD_BYTES, MediaError, validateMp4 } from "../src/validate/index.js"
import * as F from "./fixtures/media.js"
import * as M from "./fixtures/mp4-metadata.js"

const MAX = DEFAULT_MAX_UPLOAD_BYTES
const META: [number, string] = [422, "metadata forbidden"]
const LOCATION: [number, string] = [422, "location metadata forbidden"]

const outcome = (run: () => unknown): string | [number, string] => {
  try {
    run()
    return "ok"
  } catch (error) {
    if (!(error instanceof MediaError)) throw error
    return [error.status, error.message]
  }
}

const keep = (bytes: Uint8Array, mode: MetadataMode = "keep") => outcome(() => classify(bytes, false, MAX, mode))

/** Sanitize under keep: the result must pass keep validation. */
const cleansUnderKeep = (bytes: Uint8Array): Uint8Array => {
  const result = Effect.runSync(sanitize(bytes, { mode: "keep" }))
  if (result.kind !== "clean") throw new Error("expected clean")
  expect(keep(result.bytes)).toBe("ok")
  return result.bytes
}

const timed = <A>(run: () => A): { value: A; ms: number } => {
  const start = performance.now()
  const value = run()
  return { value, ms: performance.now() - start }
}

const segment = (marker: number, payload: Uint8Array): Uint8Array =>
  F.bytes([0xff, marker, (payload.length + 2) >> 8, (payload.length + 2) & 255], payload)
const xmpSeg = (packet: Uint8Array | string) => segment(0xe1, F.bytes("http://ns.adobe.com/xap/1.0/\0", packet))
const pkt = (body: string) =>
  `<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">${body}</rdf:RDF></x:xmpmeta>`
const EX = 'xmlns:exif="http://ns.adobe.com/exif/1.0/"'

describe("a: XMP forms", () => {
  const utf16 = (s: string): Uint8Array => {
    const out = new Uint8Array(2 + 2 * s.length)
    out[0] = 0xfe
    out[1] = 0xff
    for (let i = 0; i < s.length; i++) out[3 + 2 * i] = s.charCodeAt(i)
    return out
  }
  const cases: Array<[string, Uint8Array | string]> = [
    ["prefixed attribute", pkt(`<rdf:Description ${EX} exif:GPSLatitude="40,1N"/>`)],
    ["default-namespace element", pkt(`<rdf:Description><GPSLatitude xmlns="http://ns.adobe.com/exif/1.0/">40,1N</GPSLatitude></rdf:Description>`)],
    ["default-namespace attribute", pkt(`<rdf:Description xmlns="http://ns.adobe.com/exif/1.0/" GPSLatitude="40,1N"/>`)],
    ["non-ASCII prefix", new TextEncoder().encode(pkt(`<rdf:Description><é:GPSLatitude xmlns:é="http://ns.adobe.com/exif/1.0/">40</é:GPSLatitude></rdf:Description>`))],
    ["UTF-16 packet", utf16(pkt(`<rdf:Description ${EX} exif:GPSLatitude="40,1N"/>`))],
    ["place name without prefix", pkt(`<rdf:Description><Sublocation>Oakland</Sublocation></rdf:Description>`)],
    ["NUL inside the packet", F.bytes(pkt("<rdf:Description/>"), [0], " ")],
  ]

  test.each(cases)("%s is location under keep and is cleaned by the sanitizer", (_name, packet) => {
    const jpeg = F.jpeg({ before: [xmpSeg(packet)] })
    expect(keep(jpeg)).toEqual(LOCATION)
    expect(keep(jpeg, "keep-gps")).toBe("ok")
    // Blanked in place (same length), or, when unreadable, gone with its segment (an all-space packet is invalid XMP).
    expect([jpeg.length, F.jpeg({ before: [] }).length]).toContain(cleansUnderKeep(jpeg).length)
  })

  test("trailing NUL padding is still readable", () => {
    expect(keep(F.jpeg({ before: [xmpSeg(F.bytes(F.xmpPacket(), [0, 0, 0]))] }))).toBe("ok")
  })

  test("targeted blanking keeps the rest; an unclosed property blanks the whole packet", () => {
    const targeted = blankXmpLocation(F.xmpPacket({ gps: true, city: true }))
    expect(String.fromCharCode(...targeted)).toContain('tiff:Make="Canon"')
    expect(xmpHasLocation(targeted)).toBe(false)
    const unclosed = F.bytes(pkt("<rdf:Description><exif:GPSLatitude>40"), "</rdf:Description>")
    const whole = blankXmpLocation(unclosed)
    expect(whole.length).toBe(unclosed.length)
    expect(whole.every((b) => b === 0x20)).toBe(true)
  })

  test("many unclosed location elements and attributes scan in linear time", () => {
    const n = 200_000
    for (const unit of ["<x:GPSa>", '<a:GPS <b:City ', ' GPS="', "<é:GPSLatitude "]) {
      const packet = F.bytes(unit.repeat(n / unit.length + 1))
      const { value, ms } = timed(() => [xmpHasLocation(packet), blankXmpLocation(packet)] as const)
      expect(value[0]).toBe(true)
      expect(xmpHasLocation(value[1])).toBe(false)
      expect(ms).toBeLessThan(1000)
    }
  })
})

// A little-endian TIFF builder, as in the review's reproducer.
const u16 = (v: number) => [v & 255, v >> 8]
const u32 = (v: number) => [v & 255, (v >> 8) & 255, (v >> 16) & 255, (v >>> 24) & 255]
const entry = (tag: number, type: number, count: number, val: number) => [...u16(tag), ...u16(type), ...u32(count), ...u32(val)]
const ifd = (entries: number[][], next = 0) => [...u16(entries.length), ...entries.flat(), ...u32(next)]
const HEADER = [0x49, 0x49, 0x2a, 0, ...u32(8)]
const GPS_ENTRIES = [entry(1, 2, 2, 0x4e)]
const exifSeg = (tiff: number[] | Uint8Array) => segment(0xe1, F.bytes("Exif\0\0", tiff))
/** IFD0 with GPSInfo, then the GPS IFD. */
const TIFF_GPS0 = [...HEADER, ...ifd([entry(0x8825, 4, 1, 26)]), ...ifd(GPS_ENTRIES)]

describe("b: IFDs past IFD0, thumbnails and fan-out", () => {
  test("GPS in IFD0 (control)", () => {
    expect(keep(F.jpeg({ before: [exifSeg(TIFF_GPS0)] }))).toEqual(LOCATION)
  })

  test("GPS reached through the Exif IFD", () => {
    const gpsOff = 26 + 18
    const tiff = [...HEADER, ...ifd([entry(0x8769, 4, 1, 26)]), ...ifd([entry(0x8825, 4, 1, gpsOff)]), ...ifd(GPS_ENTRIES)]
    const jpeg = F.jpeg({ before: [exifSeg(tiff)] })
    expect(keep(jpeg)).toEqual(LOCATION)
    const out = cleansUnderKeep(jpeg)
    expect(keep(out)).toBe("ok")
  })

  test("GPS reached through the Interop pointer and through SubIFDs", () => {
    const viaInterop = [...HEADER, ...ifd([entry(0xa005, 4, 1, 26)]), ...ifd([entry(0x8825, 4, 1, 44)]), ...ifd(GPS_ENTRIES)]
    // Interop in IFD0 and SubIFDs are outside the allow-list: refused unread.
    expect(keep(F.jpeg({ before: [exifSeg(viaInterop)] }))).not.toBe("ok")
    const viaSub = [...HEADER, ...ifd([entry(0x014a, 4, 1, 26)]), ...ifd([entry(0x8825, 4, 1, 44)]), ...ifd(GPS_ENTRIES)]
    expect(keep(F.jpeg({ before: [exifSeg(viaSub)] }))).not.toBe("ok")
  })

  test("XMP in IFD1, not only IFD0", () => {
    const packet = Array.from(F.xmpPacket({ gps: true }))
    const ifd1At = 8 + 18
    const xmpAt = ifd1At + 18
    const tiff = [...HEADER, ...ifd([entry(0x0112, 3, 1, 1)], ifd1At), ...ifd([entry(0x02bc, 7, packet.length, xmpAt)]), ...packet]
    expect(keep(F.jpeg({ before: [exifSeg(tiff)] }))).not.toBe("ok")
  })

  const withThumb = (thumb: Uint8Array): Uint8Array => {
    const ifd0Len = 18
    const ifd1Len = 2 + 24 + 4
    const at = 8 + ifd0Len + ifd1Len
    const tiff = [
      ...HEADER,
      ...ifd([entry(0x0112, 3, 1, 1)], 8 + ifd0Len),
      ...ifd([entry(0x0201, 4, 1, at), entry(0x0202, 4, 1, thumb.length)]),
      ...thumb,
    ]
    return F.jpeg({ before: [exifSeg(tiff)] })
  }

  test("an IFD1 thumbnail with its own EXIF GPS is location; the sanitizer strips the thumbnail's metadata", () => {
    const jpeg = withThumb(F.jpeg({ before: [exifSeg(TIFF_GPS0)] }))
    expect(keep(jpeg)).toEqual(LOCATION)
    const out = cleansUnderKeep(jpeg)
    expect(keep(out)).toBe("ok")
    // The thumbnail stays, without its APP1.
    expect(out.length).toBe(withThumb(F.jpeg({ before: [] })).length)
  })

  test("a clean thumbnail is accepted and kept; an unreadable one is refused", () => {
    const clean = withThumb(F.jpeg({ before: [F.JFIF_APP0] }))
    expect(keep(clean)).toBe("ok")
    expect(cleansUnderKeep(clean)).toEqual(clean)
    expect(keep(withThumb(F.bytes("not a jpeg")))).toEqual(META)
    const hidden = withThumb(F.jpeg({ before: [segment(0xe4, F.bytes("x", F.xmpPacket()))] }))
    expect(keep(hidden)).toEqual(META)
  })

  test("nested fan-out (N=40) is refused within the scan budget, fast", () => {
    const N = 40
    const leaf = [...HEADER, ...ifd([])]
    const res = (id: number, data: number[]) => [
      0x38, 0x42, 0x49, 0x4d, id >> 8, id & 255, 0, 0,
      ...[0, 0, 0, 0].map((_, i) => (data.length >>> (24 - 8 * i)) & 255),
      ...data, ...(data.length & 1 ? [0] : []),
    ]
    const mk = (child: number[]) => {
      const tableLen = 8 + 2 + 12 * N + 4
      return [...HEADER, ...ifd(Array.from({ length: N }, () => entry(0x8649, 1, child.length, tableLen))), ...child]
    }
    const ps3 = Array.from({ length: N }, () => res(0x0422, leaf)).flat()
    const ps1 = Array.from({ length: N }, () => res(0x0422, mk(ps3))).flat()
    const png = F.png({ extra: [F.pngChunk("eXIf", new Uint8Array(mk(ps1)))] })
    const v = timed(() => keep(png))
    expect(v.value).toEqual(META)
    expect(v.ms).toBeLessThan(1000)
    const s = timed(() => Effect.runSync(sanitize(png, { mode: "keep" })))
    expect(s.value).toMatchObject({ kind: "clean", bytes: F.png() })
    expect(s.ms).toBeLessThan(1000)
  })
})

describe("c: extended XMP limits", () => {
  const ext = (guid: string, full: number, offset: number, data: Uint8Array | string = "") =>
    segment(0xe1, F.bytes("http://ns.adobe.com/xmp/extension/\0", guid.padStart(32, "0"), u32be(full), u32be(offset), data))
  const u32be = (n: number) => [(n >>> 24) & 255, (n >> 16) & 255, (n >> 8) & 255, n & 255]

  test("3000 GUIDs are refused fast without allocating their packets", () => {
    const n = 3000
    const jpeg = F.jpeg({ before: Array.from({ length: n }, (_, i) => ext(String(i), n * 70, 0)) })
    const v = timed(() => keep(jpeg))
    expect(v.value).toEqual(META)
    expect(v.ms).toBeLessThan(1000)
    const s = timed(() => Effect.runSync(sanitize(jpeg, { mode: "keep" })))
    expect(s.value).toMatchObject({ kind: "clean", bytes: F.jpeg({ before: [] }) })
    expect(s.ms).toBeLessThan(1000)
  })

  test("more than 1 MiB in all, overlapping chunks and inconsistent lengths are refused and dropped", () => {
    const bad = [
      F.jpeg({ before: [ext("a", 600_000, 0), ext("b", 600_000, 0)] }),
      F.jpeg({ before: [ext("a", 10, 0, "abcdef"), ext("a", 10, 4, "ghij")] }),
      F.jpeg({ before: [ext("a", 10, 0, "abc"), ext("a", 12, 3, "def")] }),
      F.jpeg({ before: [ext("a", 4, 2, "abcdef")] }),
    ]
    for (const jpeg of bad) {
      expect(keep(jpeg)).toEqual(META)
      expect(cleansUnderKeep(jpeg)).toEqual(F.jpeg({ before: [] }))
    }
    const x = '<x:xmpmeta xmlns:x="adobe:ns:meta/"/>'
    expect(keep(F.jpeg({ before: [ext("a", x.length, 0, x.slice(0, 10)), ext("a", x.length, 10, x.slice(10))] }))).toBe("ok")
  })
})

describe("d: MP4 location carriers (MP4 path)", () => {
  const box = F.box
  const mp4 = (udta: Uint8Array) => F.mp4({ moov: F.moov([F.trak()], [box("udta", udta)]) })
  const ilst = box("ilst", box("©xyz", box("data", [0, 0, 0, 1, 0, 0, 0, 0], "+40.2338-111.6585/")))
  test.each([
    ["udta/meta/ilst ©xyz", mp4(M.itunesMeta()), LOCATION],
    ["ilst directly in udta", mp4(ilst), META],
    ["meta in meta", mp4(box("meta", [0, 0, 0, 0], box("meta", [0, 0, 0, 0], M.itunesMeta()))), LOCATION],
    ["xml in udta with GPS", mp4(box("xml ", '<x exif:GPSLatitude="1"/>')), LOCATION],
    ["keys+ilst in udta", mp4(M.appleMeta().subarray(8)), META],
  ] as const)("%s is refused under keep", (_name, bytes, expected) => {
    expect(outcome(() => validateMp4(bytes, 1 << 26, "keep"))).toEqual(expected)
  })
})
