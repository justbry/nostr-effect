/**
 * Stage 4e: `inspect` lists a file's metadata, and `sanitize` reports what it
 * removed and kept (the difference of two inspections).
 */
import { readFileSync } from "node:fs"
import { Effect } from "effect"
import { describe, expect, test } from "vite-plus/test"
import { inspect, type MetadataItem, stripReport } from "../src/inspect/index.js"
import { METADATA_MODES, type MetadataMode } from "../src/metadata.js"
import { sanitize } from "../src/sanitize/index.js"
import * as F from "./fixtures/media.js"
import * as M from "./fixtures/mp4-metadata.js"

const mov = new Uint8Array(readFileSync(new URL("./fixtures/ffmpeg-hevc-location.mov", import.meta.url)))

const labels = (items: ReadonlyArray<MetadataItem>): string[] => items.map((i) => `${i.category}|${i.source}|${i.label}|${i.value ?? ""}`)
const has = (items: ReadonlyArray<MetadataItem>, category: string, label: string, value?: string): boolean =>
  items.some((i) => i.category === category && i.label === label && (value === undefined || i.value === value))
const run = (bytes: Uint8Array, mode: MetadataMode) => Effect.runSync(sanitize(bytes, { mode }))

describe("inspect", () => {
  test("a camera JPEG: EXIF camera and GPS, XMP, IPTC place names, comment, colour profile", () => {
    const i = inspect(F.cameraJpeg({ gps: true }))
    expect(i.mime).toBe("image/jpeg")
    expect(i.hasLocation).toBe(true)
    expect(has(i.items, "camera", "Camera make", "Canon")).toBe(true)
    expect(has(i.items, "camera", "Camera model", "EOS R5")).toBe(true)
    // 40°26'46.14" N, 79°58'56.4" W
    expect(has(i.items, "location", "GPS position", "40.44615, -79.98233")).toBe(true)
    expect(has(i.items, "location", "GPS latitude")).toBe(true)
    expect(has(i.items, "location", "City", "Pittsburgh")).toBe(true)
    expect(has(i.items, "location", "Country", "USA")).toBe(true)
    expect(has(i.items, "description", "Comment", "hello")).toBe(true)
    expect(has(i.items, "colour-profile", "Colour profile")).toBe(true)
  })

  test("without GPS there is no location item", () => {
    const i = inspect(F.cameraJpeg())
    expect(i.hasLocation).toBe(false)
    expect(has(i.items, "camera", "Camera make", "Canon")).toBe(true)
  })

  test.each([
    ["png", () => F.cameraPng({ gps: true }), "image/png"],
    ["webp", () => F.cameraWebp({ gps: true }), "image/webp"],
    ["gif", () => F.cameraGif({ gps: true }), "image/gif"],
  ] as const)("%s carries its location and camera", (_, make, mime) => {
    const i = inspect(make())
    expect(i.mime).toBe(mime)
    expect(i.hasLocation).toBe(true)
    expect(has(i.items, "camera", "Camera make", "Canon")).toBe(true)
  })

  test("a TIFF / DNG file is read as EXIF itself, GPS and orientation included", () => {
    for (const le of [true, false]) {
      const i = inspect(F.tiff({ le, ifd0: F.CAMERA_FIELDS(6), gps: F.GPS_FIELDS }))
      expect(i.mime).toBe("image/tiff")
      expect(has(i.items, "location", "GPS position", "40.44615, -79.98233")).toBe(true)
      expect(has(i.items, "orientation", "Orientation", "rotated 90°")).toBe(true)
    }
  })

  test("an iPhone-style QuickTime file: Apple keys, a bare location key, loci, encoder", () => {
    const i = inspect(mov)
    expect(i.mime).toBe("video/quicktime")
    expect(labels(i.items)).toEqual([
      "location|MP4 keys|GPS position|40.2338, -111.6585",
      "camera|MP4 keys|Camera make|Apple",
      "camera|MP4 keys|Camera model|iPhone 15",
      "location|MP4 keys|location|40.2338, -111.6585",
      "software|MP4 keys|encoder|Lavf62.12.101",
      "location|MP4 udta|Place (3GPP)|40.2338, -111.6585",
    ])
  })

  test("timed metadata tracks are listed with their codec", () => {
    for (const [handler, codec] of [["meta", "mebx"], ["meta", "gpmd"], ["camm", "camm"]] as const) {
      const i = inspect(M.mp4m({ tracks: [{ handler, codec }] }))
      expect(i.items.some((x) => x.category === "timed-metadata" && x.value === codec)).toBe(true)
    }
    expect(inspect(M.mp4m({ tracks: [{ handler: "tmcd", codec: "tmcd", sample: "\u0000\u0000\u0000\u0001" }] })).items).toEqual([])
  })

  test("a coordinate in any text is location, whatever its key or atom", () => {
    for (const c of ["coordinate under a plain key", "udta ©inf coordinate"]) {
      const input = M.cases().find((x) => x.name === c)?.bytes ?? new Uint8Array()
      expect(inspect(input).hasLocation).toBe(true)
    }
  })

  test("a clean file has no items; an unknown type is named and has none", () => {
    expect(inspect(F.jpeg()).items).toEqual([])
    expect(inspect(M.mp4m()).items).toEqual([])
    expect(inspect(F.PDF)).toEqual({ mime: "application/pdf", items: [], hasLocation: false })
  })

  test("data after a JPEG's end (a Motion Photo) is listed", () => {
    const i = inspect(F.jpeg({ trailing: Uint8Array.from([0, 0, 0, 8, 0x66, 0x74, 0x79, 0x70]) }))
    expect(i.items.some((x) => x.label === "Video after the image (Motion Photo)")).toBe(true)
  })

  test("an XMP packet it cannot read counts as location, as the relay counts it", () => {
    const utf16 = Uint8Array.from([0xfe, 0xff, 0, 0x3c, 0, 0x78])
    const i = inspect(F.jpeg({ before: [F.jpegXmp(utf16)] }))
    expect(i.hasLocation).toBe(true)
  })

  test("never throws: truncations and byte flips of every fixture", () => {
    const inputs = [F.cameraJpeg({ gps: true }), F.cameraPng({ gps: true }), F.cameraWebp({ gps: true }), F.cameraGif({ gps: true }), mov, M.mp4m({ moov: [M.appleMeta(), M.udtaGps()] })]
    let seed = 7
    const rnd = (n: number): number => {
      seed = (seed * 1103515245 + 12345) & 0x7fffffff
      return seed % n
    }
    for (const input of inputs) {
      for (let k = 0; k < 150; k++) {
        const b = input.slice(0, k % 3 === 0 ? rnd(input.length) : input.length)
        if (b.length > 0) for (let f = 0; f < 4; f++) b[rnd(b.length)] = rnd(256)
        expect(() => inspect(b)).not.toThrow()
      }
    }
  })

  test("thousands of nested blocks stay within the item cap and the byte budget", () => {
    // IFD0 with 2,000 XMP tags, each a 4 KiB packet with GPS.
    const packet = F.xmpPacket({ gps: true, pad: 4000 })
    const fields = Array.from({ length: 2000 }, () => F.tiffUndefined(0x02bc, packet))
    const started = performance.now()
    const i = inspect(F.tiff({ ifd0: fields }))
    expect(performance.now() - started).toBeLessThan(20_000)
    expect(i.items.length).toBeLessThanOrEqual(501)
    expect(i.hasLocation).toBe(true)
  })
})

describe("sanitize report", () => {
  test("keep removes only location and keeps the rest", () => {
    const r = run(F.cameraJpeg({ gps: true }), "keep").report
    expect(r.removed.length).toBeGreaterThan(0)
    expect(r.removed.every((i) => i.category === "location")).toBe(true)
    expect(r.kept.some((i) => i.category === "location")).toBe(false)
    expect(has(r.kept, "camera", "Camera make", "Canon")).toBe(true)
    expect(has(r.kept, "description", "Comment", "hello")).toBe(true)
    expect(has(r.removed, "location", "GPS position", "40.44615, -79.98233")).toBe(true)
    expect(has(r.removed, "location", "City", "Pittsburgh")).toBe(true)
  })

  test("strip removes everything; keep-gps removes nothing", () => {
    const input = F.cameraJpeg({ gps: true })
    const all = inspect(input).items
    const strip = run(input, "strip").report
    expect(strip.kept).toEqual([])
    expect(strip.removed).toEqual(all)
    const gps = run(input, "keep-gps").report
    expect(gps.removed).toEqual([])
    expect(gps.kept).toEqual(all)
  })

  test("the iPhone-style video: every coordinate removed, camera and encoder kept", () => {
    const r = run(mov, "keep").report
    expect(labels(r.removed)).toEqual([
      "location|MP4 keys|GPS position|40.2338, -111.6585",
      "location|MP4 keys|location|40.2338, -111.6585",
      "location|MP4 udta|Place (3GPP)|40.2338, -111.6585",
    ])
    expect(r.kept.map((i) => i.label)).toEqual(["Camera make", "Camera model", "encoder"])
  })

  test("a timed metadata track freed under keep is reported removed", () => {
    const r = run(M.mp4m({ tracks: [{ handler: "meta", codec: "mebx" }] }), "keep").report
    expect(r.removed.map((i) => i.category)).toEqual(["timed-metadata"])
  })

  test("a photo that needs re-encoding under strip reports every item removed", () => {
    const out = run(F.cameraJpeg({ gps: true, orientation: 6 }), "strip")
    expect(out.kind).toBe("needs-reencode")
    expect(out.report.kept).toEqual([])
    expect(out.report.removed.length).toBe(inspect(F.cameraJpeg({ gps: true, orientation: 6 })).items.length)
  })

  test("every mode: the report's kept items are what inspect sees in the result", () => {
    for (const mode of METADATA_MODES) {
      const out = run(F.cameraPng({ gps: true }), mode)
      if (out.kind !== "clean") continue
      expect(out.report).toEqual(stripReport(F.cameraPng({ gps: true }), out.bytes))
      expect(out.report.kept).toEqual(inspect(out.bytes).items)
    }
  })
})
