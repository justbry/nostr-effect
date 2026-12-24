/**
 * Stage 4 MP4 metadata: `validateMp4` under strip / keep / keep-gps and the
 * in-place `sanitizeMp4` that frees or blanks boxes without moving a byte.
 */
import { describe, expect, test } from "vite-plus/test"
import { MediaError } from "../src/errors.js"
import { METADATA_MODES, type MetadataMode } from "../src/metadata.js"
import { sanitizeMp4 } from "../src/sanitize/mp4.js"
import { validateMp4 } from "../src/validate/mp4.js"
import * as F from "./fixtures/media.js"
import * as M from "./fixtures/mp4-metadata.js"

const MAX = 100 * 1024 * 1024

const outcome = (run: () => unknown): string | [number, string] => {
  try {
    run()
    return "ok"
  } catch (error) {
    if (!(error instanceof MediaError)) throw error
    return [error.status, error.message]
  }
}

const EXPECT: Record<M.Expect, string | [number, string]> = {
  ok: "ok",
  metadata: [422, "metadata forbidden"],
  location: [422, "location metadata forbidden"],
}

const expected = (c: M.Case, mode: MetadataMode): string | [number, string] =>
  EXPECT[mode === "strip" ? c.strip : mode === "keep" ? c.keep : c.keepGps]

interface Found {
  readonly kind: string
  readonly offset: number
  readonly start: number
  readonly end: number
}

/** Every box reachable through the standard containers, for inspecting outputs. */
const walk = (bytes: Uint8Array, start = 0, end = bytes.length, out: Found[] = []): Found[] => {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  let off = start
  while (off + 8 <= end) {
    let size = view.getUint32(off)
    let header = 8
    if (size === 1) {
      size = Number(view.getBigUint64(off + 8))
      header = 16
    } else if (size === 0) size = end - off
    const kind = String.fromCharCode(...bytes.subarray(off + 4, off + 8))
    out.push({ kind, offset: off, start: off + header, end: off + size })
    if (["moov", "trak", "mdia", "minf", "stbl", "udta"].includes(kind)) walk(bytes, off + header, off + size, out)
    off += size
  }
  return out
}

/** The mdat payload and every stco / co64 entry: what must never move. */
const media = (bytes: Uint8Array): { mdat: number[]; offsets: number[] } => {
  const boxes = walk(bytes)
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  const mdat = boxes.find((b) => b.kind === "mdat")
  const offsets = boxes.flatMap((b) => {
    if (b.kind === "stco") return Array.from({ length: view.getUint32(b.start + 4) }, (_, i) => view.getUint32(b.start + 8 + 4 * i))
    if (b.kind === "co64") return Array.from({ length: view.getUint32(b.start + 4) }, (_, i) => Number(view.getBigUint64(b.start + 8 + 8 * i)))
    return []
  })
  return { mdat: mdat === undefined ? [] : Array.from(bytes.subarray(mdat.start, mdat.end)), offsets }
}

const latin1 = (bytes: Uint8Array): string => String.fromCharCode(...bytes)

describe("validateMp4 metadata modes", () => {
  for (const c of M.cases()) {
    test.each(METADATA_MODES.map((m) => [m]))(`${c.name} under %s`, (mode) => {
      expect(outcome(() => validateMp4(c.bytes, MAX, mode))).toEqual(expected(c, mode))
    })
  }

  test("the stage-3 fixtures decide as before under strip and as expected under keep", () => {
    const udtaGps = F.mp4({ moov: F.moov([F.trak()], [F.box("udta", F.box("©xyz", "+40.0-074.0/"))]) })
    const meta = F.mp4({ moov: F.moov([F.trak()], [F.box("meta", [0, 0, 0, 0])]) })
    const uuid = F.mp4({ tail: [F.box("uuid", new Uint8Array(16))] })
    expect([udtaGps, meta, uuid].map((b) => outcome(() => validateMp4(b, MAX)))).toEqual([EXPECT.metadata, EXPECT.metadata, EXPECT.metadata])
    expect([udtaGps, meta, uuid].map((b) => outcome(() => validateMp4(b, MAX, "keep")))).toEqual([EXPECT.location, "ok", EXPECT.location])
    expect([udtaGps, meta, uuid].map((b) => outcome(() => validateMp4(b, MAX, "keep-gps")))).toEqual(["ok", "ok", "ok"])
  })

  test("structural checks still apply under keep and keep-gps", () => {
    const udta = [F.box("udta", M.TOO, M.DAY)]
    for (const mode of ["keep", "keep-gps"] as const) {
      expect(outcome(() => validateMp4(F.mp4({ moov: F.moov([F.trak(), F.trak()], udta) }), MAX, mode))).toEqual(EXPECT.metadata)
      expect(outcome(() => validateMp4(F.mp4({ moov: F.moov([F.trak({ codec: "hev1" })], udta) }), MAX, mode))).toEqual([415, "wrong codec"])
      expect(outcome(() => validateMp4(F.mp4({ moov: F.moov([F.trak({ duration: 601_000 })], udta) }), MAX, mode))).toEqual([422, "duration too long"])
      expect(outcome(() => validateMp4(F.mp4({ moovLast: true, moov: F.moov([F.trak()], udta) }), MAX, mode))).toEqual([422, "moov atom must precede mdat"])
      expect(outcome(() => validateMp4(F.mp4({ moov: F.moov([F.trak({ handler: "meta", codec: "mebx" })]) }), MAX, mode))).toEqual(EXPECT.metadata)
    }
  })

  test("a malformed metadata box is an invalid video", () => {
    const badKeys = F.box("meta", M.hdlr("mdta"), F.box("keys", [0, 0, 0, 0], [0, 0, 0, 5], [0, 0, 0, 12]))
    const badUdta = F.box("udta", [0, 0, 0, 40], "©too")
    for (const extra of [badKeys, badUdta]) {
      expect(outcome(() => validateMp4(M.mp4m({ moov: [extra] }), MAX, "keep"))).toEqual([422, "invalid video"])
    }
  })
})

describe("sanitizeMp4", () => {
  for (const c of M.cases()) {
    for (const mode of METADATA_MODES) {
      const before = expected(c, mode)
      // A file the mode refuses for its tracks or unknown structure under keep-gps is not fixable.
      const fixable = c.name !== "gpmf track" && !(mode === "keep-gps" && before !== "ok")
      test(`${c.name} under ${mode}`, () => {
        if (!fixable) {
          expect(outcome(() => sanitizeMp4(c.bytes, mode))).toEqual(EXPECT.metadata)
          return
        }
        const input = c.bytes.slice()
        const out = sanitizeMp4(input, mode)
        expect(input).toEqual(c.bytes)
        expect(out.length).toBe(c.bytes.length)
        expect(outcome(() => validateMp4(out, MAX, mode))).toBe("ok")
        expect(media(out)).toEqual(media(c.bytes))
        expect(sanitizeMp4(out, mode)).toEqual(out)
        if (before === "ok") expect(out).toEqual(c.bytes)
      })
    }
  }

  test("keep frees location atoms and keeps the rest of udta", () => {
    const input = M.mp4m({ moov: [M.udtaGps()] })
    const out = sanitizeMp4(input, "keep")
    const kinds = walk(out).map((b) => b.kind)
    expect(kinds).toContain("©too")
    expect(kinds).toContain("©day")
    expect(kinds).not.toContain("©xyz")
    expect(kinds).toContain("free")
    expect(latin1(out)).not.toContain(M.GPS_ISO6709)
    expect(latin1(out)).toContain("Lavf61.7.100")
    expect(latin1(out)).toContain("2026-12-24T10:00:00Z")
  })

  test("keep frees an unknown vendor udta child; keep-gps keeps it", () => {
    const input = M.mp4m({ moov: [F.box("udta", M.VENDOR, M.TOO)] })
    const kept = walk(sanitizeMp4(input, "keep")).map((b) => b.kind)
    expect(kept).not.toContain("Xtra")
    expect(kept).toContain("free")
    expect(kept).toContain("\u00a9too")
    expect(sanitizeMp4(input, "keep-gps")).toBe(input)
  })

  test("keep frees a meta whose keys leave the mdta namespace", () => {
    const out = sanitizeMp4(M.mp4m({ moov: [M.appleMeta({ namespace: "udta" })] }), "keep")
    expect(latin1(out)).not.toContain(M.GPS_ISO6709)
    expect(walk(out).map((b) => b.kind)).not.toContain("meta")
  })

  test.each(["udta ilst ©xyz (no meta)", "udta hdlr keys ilst (no meta)", "meta meta ilst ©xyz", "udta xml gps"])("keep sanitize removes location from %s", (name) => {
    const c = M.cases().find((x) => x.name === name)
    if (c === undefined) throw new Error("fixture")
    const out = sanitizeMp4(c.bytes, "keep")
    expect(outcome(() => validateMp4(out, MAX, "keep"))).toBe("ok")
    const text = latin1(out)
    expect(text).not.toContain(M.GPS_ISO6709)
    expect(text).not.toMatch(/GPS/)
    expect(outcome(() => validateMp4(c.bytes, MAX, "keep-gps"))).toBe("ok")
  })

  test("keep drops the Apple location item, keeps the make item and the keys", () => {
    const out = sanitizeMp4(M.mp4m({ moov: [M.appleMeta()] }), "keep")
    const text = latin1(out)
    expect(text).not.toContain(M.GPS_ISO6709)
    expect(text).toContain("Apple")
    expect(text).toContain(M.APPLE_LOCATION_KEY)
    expect(text).toContain(M.APPLE_MAKE_KEY)
  })

  test("keep blanks XMP GPS in place and keeps its other properties", () => {
    const input = M.mp4m({ moov: [M.xmpUuid(true)] })
    const out = sanitizeMp4(input, "keep")
    const text = latin1(out)
    expect(text).not.toMatch(/GPS/)
    expect(text).toContain('xmp:CreatorTool="TestCam 1.0"')
    expect(walk(out).map((b) => b.kind)).toContain("uuid")
  })

  test("keep frees unknown uuid boxes, 64-bit ones keep their largesize header", () => {
    const input = M.mp4m({ tail: [M.unknownUuid64()] })
    const out = sanitizeMp4(input, "keep")
    const last = walk(out).at(-1)
    expect(last?.kind).toBe("free")
    expect(last?.start).toBe((last?.offset ?? 0) + 16)
    expect(Array.from(out.subarray(last?.offset ?? 0, (last?.offset ?? 0) + 4))).toEqual([0, 0, 0, 1])
    expect(out.subarray(last?.start ?? 0).every((v) => v === 0)).toBe(true)
  })

  test("strip frees every metadata box", () => {
    const c = M.cases().find((x) => x.name === "everything")
    if (c === undefined) throw new Error("fixture")
    const out = sanitizeMp4(c.bytes, "strip")
    const text = latin1(out)
    for (const s of [M.GPS_ISO6709, "Lavf", "Apple", "TestCam", "vendor gps?", "Provo"]) expect(text).not.toContain(s)
  })

  test("structural problems are not fixed", () => {
    const udta = [M.udtaGps()]
    for (const mode of METADATA_MODES) {
      expect(outcome(() => sanitizeMp4(F.mp4({ moovLast: true, moov: F.moov([F.trak()], udta) }), mode))).toEqual([422, "moov atom must precede mdat"])
      expect(outcome(() => sanitizeMp4(F.mp4({ moov: F.moov([F.trak({ codec: "hev1" })], udta) }), mode))).toEqual([415, "wrong codec"])
      expect(outcome(() => sanitizeMp4(F.mp4({ moov: F.moov([F.trak(), F.trak()], udta) }), mode))).toEqual(EXPECT.metadata)
    }
  })
})

describe("mutation fuzz", () => {
  /** mulberry32: a small seeded PRNG so failures reproduce. */
  const rng = (seed: number) => () => {
    seed = (seed + 0x6d2b79f5) | 0
    let t = seed
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }

  const mutate = (input: Uint8Array, next: () => number): Uint8Array => {
    const out = input.slice()
    const r = next()
    if (r < 0.15) return out.subarray(0, Math.floor(next() * out.length))
    const flips = 1 + Math.floor(next() * 4)
    for (let i = 0; i < flips; i++) {
      const at = Math.floor(next() * out.length)
      out[at] = next() < 0.3 ? [0, 1, 0xff, 8][Math.floor(next() * 4)] ?? 0 : Math.floor(next() * 256)
    }
    return out
  }

  const only = (run: () => unknown): void => {
    try {
      run()
    } catch (error) {
      if (!(error instanceof MediaError)) throw error
    }
  }

  test.each(M.cases().map((c, i) => [c.name, c.bytes, i] as const))("%s: only MediaError, and a sanitized output validates", (_name, input, i) => {
    const next = rng(0x5eed + i)
    for (let round = 0; round < 200; round++) {
      const bytes = mutate(input, next)
      for (const mode of METADATA_MODES) {
        only(() => validateMp4(bytes, MAX, mode))
        let out: Uint8Array | undefined
        only(() => {
          out = sanitizeMp4(bytes, mode)
        })
        if (out !== undefined) {
          expect(out.length).toBe(bytes.length)
          expect(outcome(() => validateMp4(out as Uint8Array, MAX, mode))).toBe("ok")
        }
      }
    }
  })
})
