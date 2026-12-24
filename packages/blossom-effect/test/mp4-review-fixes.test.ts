/**
 * Stage 4e review regressions on the video path: subtitle tracks under keep,
 * a linear sample table walk, fragmented MP4 under keep, the ISO 6709 shape.
 * (Table-driven cases live in ./fixtures/mp4-metadata.ts.)
 */
import { readFileSync } from "node:fs"
import { describe, expect, test } from "vite-plus/test"
import { MediaError } from "../src/errors.js"
import { sanitizeMp4, sampleRanges } from "../src/sanitize/mp4.js"
import { ISO6709, readBoxes, trackHandler, validateMp4 } from "../src/validate/mp4.js"
import { box } from "./fixtures/media.js"
import { hdlr, mp4m } from "./fixtures/mp4-metadata.js"

const MAX = 100 * 1024 * 1024
const FLAGS = [0, 0, 0, 0]
const u32 = (n: number): number[] => [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]
const latin1 = (b: Uint8Array): string => Buffer.from(b).toString("latin1")

const outcome = (run: () => unknown): string | [number, string] => {
  try {
    run()
    return "ok"
  } catch (error) {
    if (!(error instanceof MediaError)) throw error
    return [error.status, error.message]
  }
}

describe("ISO6709", () => {
  test.each([
    "+40.2338-111.6585/",
    "+40.2338-111.6585+016.000/",
    "+37.3349-122.0090+014.123/",
    "+4026-07958/",
    "+402646-0795856/",
    "+40.2338-111.6585",
    "shot at +40.2338-111.6585/ today",
  ])("matches %s", (text) => {
    expect(ISO6709.test(text)).toBe(true)
  })

  test.each([
    "urn:uuid:9f0c2a71-4821-4630-9b1e-0123456789ab",
    "9f0c2a71-4821-4630-9b1e-0123456789ab",
    "build 2026-1224-123",
    "+4026-07958",
    "v1+40.2338-111.6585/",
  ])("does not match %s", (text) => {
    expect(ISO6709.test(text)).toBe(false)
  })

  test("is linear on a long run of digits", () => {
    const text = `${"+40.".padEnd(200_000, "1")}-`.repeat(5)
    const t = performance.now()
    expect(ISO6709.test(text)).toBe(false)
    expect(performance.now() - t).toBeLessThan(500)
  })
})

describe("a real DJI-style subtitle GPS log under keep", () => {
  // ffmpeg 8: 1 s 64x64 H.264, AAC, and a mov_text track whose cues are `HOME(...) GPS(lon,lat,alt)`.
  const input = new Uint8Array(readFileSync(new URL("./fixtures/ffmpeg-dji-subtitle.mp4", import.meta.url)))
  const traks = (b: Uint8Array) => {
    const moov = readBoxes(b, 0, b.length).find((x) => x.kind === "moov")
    if (moov === undefined) throw new Error("fixture")
    return readBoxes(b, moov.start, moov.end).filter((x) => x.kind === "trak")
  }

  test("keep refuses it; keep-gps takes it", () => {
    expect(outcome(() => validateMp4(input, MAX, "keep"))).toEqual([422, "location metadata forbidden"])
    expect(outcome(() => validateMp4(input, MAX, "keep-gps"))).toBe("ok")
  })

  test("keep frees the text track and zeroes its cues; video and audio samples are untouched", () => {
    expect(latin1(input)).toContain("GPS(")
    const out = sanitizeMp4(input, "keep")
    expect(out.length).toBe(input.length)
    expect(outcome(() => validateMp4(out, MAX, "keep"))).toBe("ok")
    expect(latin1(out)).not.toContain("GPS(")
    expect(latin1(out)).not.toContain("40.2338")
    const byHandler = new Map(traks(input).map((t) => [trackHandler(input, t), t]))
    for (const handler of ["vide", "soun"]) {
      const trak = byHandler.get(handler)
      if (trak === undefined) throw new Error(`fixture has no ${handler} track`)
      for (const [from, to] of sampleRanges(input, trak)) expect(out.subarray(from, to)).toEqual(input.subarray(from, to))
    }
    const text = byHandler.get("text") ?? byHandler.get("sbtl")
    if (text === undefined) throw new Error("fixture has no text track")
    for (const [from, to] of sampleRanges(input, text)) expect(out.subarray(from, to).every((v) => v === 0)).toBe(true)
    expect(traks(out).map((t) => trackHandler(out, t))).toEqual(["vide", "soun"])
  })
})

describe("sampleRanges", () => {
  /** A `meta` track with `runs` stsc runs and `chunks` chunks, the reviewer's quadratic-time repro. */
  const crafted = (runs: number, chunks: number, increasing = true): Uint8Array => {
    const stsc = new Uint8Array(8 + runs * 12)
    const dv = new DataView(stsc.buffer)
    dv.setUint32(4, runs)
    for (let i = 0; i < runs; i++) {
      dv.setUint32(8 + i * 12, increasing ? i + 1 : 1)
      dv.setUint32(12 + i * 12, 1)
      dv.setUint32(16 + i * 12, 1)
    }
    const stco = new Uint8Array(8 + chunks * 4)
    new DataView(stco.buffer).setUint32(4, chunks)
    const trak = box(
      "trak",
      box("tkhd", new Uint8Array(84)),
      box(
        "mdia",
        box("mdhd", FLAGS, u32(0), u32(0), u32(1000), u32(2500), [0x55, 0xc4, 0, 0]),
        hdlr("meta"),
        box("minf", box("stbl", box("stsd", FLAGS, u32(1), u32(16), "gpmd", new Uint8Array(8)), box("stsz", FLAGS, u32(1), u32(0xffffffff)), box("stsc", stsc), box("stco", stco)))
      )
    )
    return mp4m({ moov: [trak] })
  }

  test("a large crafted sample table is walked in linear time", () => {
    const input = crafted(20_000, 80_000)
    const t = performance.now()
    const out = sanitizeMp4(input, "keep")
    expect(performance.now() - t).toBeLessThan(500)
    expect(outcome(() => validateMp4(out, MAX, "keep"))).toBe("ok")
  })

  test("stsc first_chunk that does not rise is an invalid video", () => {
    expect(outcome(() => sanitizeMp4(crafted(3, 3, false), "keep"))).toEqual([422, "invalid video"])
  })
})

describe("fragmented MP4", () => {
  const fragment = (kind: string): Uint8Array =>
    mp4m({ tail: [box(kind, box("mfhd", FLAGS, u32(1))), box("mdat", [1, 2, 3, 4])] })
  const FRAGMENTED: [number, string] = [422, "fragmented video is not supported"]

  test.each(["moof", "mfra", "sidx", "styp"])("%s: keep refuses it rather than cutting it to the first fragment", (kind) => {
    const input = fragment(kind)
    expect(outcome(() => validateMp4(input, MAX, "keep"))).toEqual(FRAGMENTED)
    expect(outcome(() => sanitizeMp4(input, "keep"))).toEqual(FRAGMENTED)
  })

  test.each(["moof", "mfra", "sidx", "styp"])("%s: keep-gps stores it unchanged; strip is as before", (kind) => {
    const input = fragment(kind)
    expect(outcome(() => validateMp4(input, MAX, "keep-gps"))).toBe("ok")
    expect(sanitizeMp4(input, "keep-gps")).toBe(input)
    expect(outcome(() => validateMp4(input, MAX, "strip"))).toEqual([422, "metadata forbidden"])
  })
})
