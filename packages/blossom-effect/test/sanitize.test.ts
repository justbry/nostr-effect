import { createHash } from "node:crypto"
import { Cause, Effect, Exit } from "effect"
import { describe, expect, test } from "vite-plus/test"
import { MediaError } from "../src/errors.js"
import type { MetadataMode } from "../src/metadata.js"
import { reencodeMime, reencodeUpright, type CanvasEnv } from "../src/sanitize/canvas.js"
import { blockHasLocation } from "../src/sanitize/exif.js"
import { readOrientation, sanitize, type Sanitized } from "../src/sanitize/index.js"
import { validateGif } from "../src/validate/gif.js"
import { validateJpeg } from "../src/validate/jpeg.js"
import { validatePng } from "../src/validate/png.js"
import { sniff } from "../src/validate/sniff.js"
import { validateWebp } from "../src/validate/webp.js"
import * as F from "./fixtures/media.js"

const MODES: ReadonlyArray<MetadataMode> = ["strip", "keep", "keep-gps"]

const VALIDATORS: Record<string, (bytes: Uint8Array, mode: MetadataMode) => void> = {
  "image/jpeg": validateJpeg,
  "image/png": validatePng,
  "image/webp": validateWebp,
  "image/gif": validateGif,
}

/** Every image fixture: the validator corpus and the metadata corpus. */
const images = (): Array<[string, Uint8Array]> => [
  ...F.corpus().filter(([, b]) => VALIDATORS[sniff(b)?.mime ?? ""] !== undefined),
  ...F.metadataCorpus().map(([name, b]) => [name, b] as [string, Uint8Array]),
]

const run = (bytes: Uint8Array, mode: MetadataMode): Exit.Exit<Sanitized, MediaError> =>
  Effect.runSyncExit(sanitize(bytes, { mode }))

const clean = (bytes: Uint8Array, mode: MetadataMode = "strip"): Uint8Array => {
  const result = Effect.runSync(sanitize(bytes, { mode }))
  if (result.kind !== "clean") throw new Error(`expected clean, got ${result.kind}`)
  return result.bytes
}

const passes = (bytes: Uint8Array, mode: MetadataMode): boolean => {
  const validate = VALIDATORS[sniff(bytes)?.mime ?? ""]
  if (validate === undefined) throw new Error("not an image")
  try {
    validate(bytes, mode)
    return true
  } catch (error) {
    if (error instanceof MediaError) return false
    throw error
  }
}

const text = (bytes: Uint8Array): string => String.fromCharCode(...bytes)

/** A sanitize failure must be a MediaError failure, never a defect. */
const expectMediaFailure = (exit: Exit.Exit<Sanitized, MediaError>, label: string): void => {
  if (Exit.isSuccess(exit)) return
  expect([label, Cause.hasDies(exit.cause)]).toEqual([label, false])
  expect(Cause.squash(exit.cause)).toBeInstanceOf(MediaError)
}

describe("sanitize properties", () => {
  for (const [name, bytes] of images()) {
    test.each(MODES)(`${name} (%s): output validates, is idempotent, and clean input comes back identical`, (mode) => {
      const exit = run(bytes, mode)
      expectMediaFailure(exit, name)
      if (Exit.isFailure(exit)) {
        // Only a structurally broken input may fail; it fails validation in every mode too.
        expect(passes(bytes, "keep-gps")).toBe(false)
        return
      }
      const result = exit.value
      if (result.kind === "needs-reencode") {
        expect(mode).toBe("strip")
        expect(readOrientation(bytes, result.mime)).toBe(result.orientation)
        return
      }
      expect(passes(result.bytes, mode)).toBe(true)
      expect(clean(result.bytes, mode)).toEqual(result.bytes)
      if (passes(bytes, mode)) expect(result.bytes).toEqual(bytes)
      if (mode === "strip") expect(passes(result.bytes, "strip")).toBe(true)
    })
  }
})

describe("strip", () => {
  test("drops every metadata segment, chunk and extension", () => {
    expect(clean(F.cameraJpeg())).toEqual(F.jpeg())
    expect(clean(F.cameraJpeg({ gps: true, le: true }))).toEqual(F.jpeg())
    expect(clean(F.cameraPng({ gps: true }))).toEqual(F.png())
    expect(clean(F.cameraWebp({ gps: true }))).toEqual(F.webpExtended(0x10))
    expect(clean(F.cameraGif({ gps: true }))).toEqual(F.gif({ ext: [F.GIF_NETSCAPE, F.bytes(F.GIF_GCE)] }))
    expect(clean(F.webpAnimated([F.vp8(), F.riffChunk("XMP ", [1])]))).toEqual(F.webpAnimated())
    expect(clean(F.jpeg({ trailing: F.bytes([1, 2, 3]) }))).toEqual(F.jpeg())
    expect(clean(F.png({ trailing: F.bytes([1]) }))).toEqual(F.png())
  })

  test("keeps the Buzz snapshot tEXt (the validator allows one)", () => {
    const snapshot = F.png({ extra: [F.pngChunk("tEXt", F.bytes("buzz_agent_snapshot\0{}"))] })
    expect(clean(snapshot)).toEqual(snapshot)
  })

  test("a rotated photo needs a re-encode", () => {
    for (const [bytes, orientation, mime] of [
      [F.cameraJpeg({ orientation: 6 }), 6, "image/jpeg"],
      [F.cameraPng({ orientation: 8 }), 8, "image/png"],
      [F.cameraWebp({ orientation: 3 }), 3, "image/webp"],
    ] as const) {
      const result = Effect.runSync(sanitize(bytes))
      expect(result).toMatchObject({ kind: "needs-reencode", orientation, mime })
      expect(Effect.runSync(sanitize(bytes, { mode: "keep" })).kind).toBe("clean")
    }
    expect(Effect.runSync(sanitize(F.cameraJpeg({ orientation: 1 }))).kind).toBe("clean")
  })
})

describe("keep", () => {
  test.each([
    ["jpeg mm", F.cameraJpeg({ gps: true })],
    ["jpeg ii", F.cameraJpeg({ gps: true, le: true })],
    ["png", F.cameraPng({ gps: true })],
    ["webp", F.cameraWebp({ gps: true })],
    ["webp mm", F.cameraWebp({ gps: true, le: false })],
  ])("%s: camera EXIF stays, location goes (the TIFF is rebuilt)", (_name, bytes) => {
    const out = clean(bytes, "keep")
    expect(out.length).toBeLessThan(bytes.length)
    expect(passes(out, "keep")).toBe(true)
    expect(text(out)).toContain("Canon")
    expect(text(out)).toContain("EOS R5")
    expect(text(out)).toContain('tiff:Make="Canon"')
    expect(text(out)).not.toContain("GPSLatitude")
    expect(text(out)).not.toContain("Pittsburgh")
    expect(passes(out, "keep")).toBe(true)
    expect(passes(bytes, "keep")).toBe(false)
  })

  test("the GPS IFD is removed and the rebuilt TIFF stays readable", () => {
    for (const le of [true, false]) {
      const t = F.tiff({ le, gps: F.GPS_FIELDS })
      const out = clean(F.jpeg({ before: [F.jpegExif(t)] }), "keep")
      const exif = out.indexOf(0x45) // "Exif\0\0", after the APP1 length
      const end = exif + ((out[exif - 2] ?? 0) << 8) + (out[exif - 1] ?? 0) - 2
      const block = out.subarray(exif + 6, end)
      expect(blockHasLocation("tiff", block)).toBe(false)
      expect(readOrientation(out, "image/jpeg")).toBe(1)
    }
    const rotated = clean(F.cameraJpeg({ gps: true, orientation: 6 }), "keep")
    expect(readOrientation(rotated, "image/jpeg")).toBe(6)
  })

  test("IPTC place names become spaces", () => {
    const out = clean(F.jpeg({ before: [F.jpegPhotoshop([[0x0404, F.IPTC_CITY]])] }), "keep")
    expect(text(out)).toContain("Title")
    expect(text(out)).not.toContain("Pittsburgh")
    expect(text(out)).not.toContain("USA")
  })

  test("extended XMP split across segments is blanked as one packet", () => {
    const packet = F.xmpPacket({ gps: true })
    const cut = packet.indexOf(0x47) + 2
    const guid = "0123456789ABCDEF0123456789ABCDEF"
    const bytes = F.jpeg({
      before: [F.jpegXmpExt(guid, packet.length, 0, packet.subarray(0, cut)), F.jpegXmpExt(guid, packet.length, cut, packet.subarray(cut))],
    })
    const out = clean(bytes, "keep")
    expect(out.length).toBe(bytes.length)
    expect(passes(out, "keep")).toBe(true)
  })

  test("PNG: compressed XMP is dropped, raw hex profiles are blanked, CRCs are rewritten", () => {
    const z = F.png({ extra: [F.pngChunk("zTXt", F.bytes("XML:com.adobe.xmp\0\0", [0x78, 0x9c, 0x03, 0x00]))] })
    expect(clean(z, "keep")).toEqual(F.png())
    const raw = F.png({ extra: [F.pngChunk("tEXt", F.rawProfile("exif", F.exifBlock(F.tiff({ gps: F.GPS_FIELDS }))))] })
    const out = clean(raw, "keep")
    expect(out.length).toBeLessThan(raw.length)
    expect(passes(out, "keep")).toBe(true)
    // The eXIf chunk of a cleaned camera PNG carries a correct CRC.
    const cam = clean(F.cameraPng({ gps: true }), "keep")
    const at = text(cam).indexOf("eXIf") - 4
    const len = new DataView(cam.buffer, cam.byteOffset).getUint32(at)
    const crc = new DataView(cam.buffer, cam.byteOffset).getUint32(at + 8 + len)
    expect(crc).toBe(crc32(cam.subarray(at + 4, at + 8 + len)))
  })

  test("GIF XMP keeps its magic trailer walk", () => {
    const out = clean(F.cameraGif({ gps: true }), "keep")
    expect(out.length).toBe(F.cameraGif({ gps: true }).length)
    expect(text(out)).toContain("XMP DataXMP")
    expect(text(out)).not.toContain("GPS")
    expect(passes(out, "keep")).toBe(true)
  })

  test("malformed EXIF is dropped rather than kept unchecked", () => {
    const bad = F.jpeg({ before: [F.JFIF_APP0, F.JPEG_EXIF_APP1] })
    expect(clean(bad, "keep")).toEqual(F.jpeg())
    expect(clean(bad, "keep-gps")).toEqual(bad)
  })
})

describe("trailing data and hidden metadata", () => {
  test("every mode cuts a Motion Photo's MP4 after EOI", () => {
    const motion = F.jpeg({ trailing: F.mp4() })
    for (const mode of MODES) expect(clean(motion, mode)).toEqual(F.jpeg())
  })

  test("keep drops an unrecognised APPn hiding EXIF; keep-gps keeps it", () => {
    const hidden = F.jpeg({ before: [F.JFIF_APP0, F.jpegApp(0xe4, F.bytes("vendor\0", F.exifBlock(F.tiff({ gps: F.GPS_FIELDS }))))] })
    expect(clean(hidden, "keep")).toEqual(F.jpeg())
    expect(clean(hidden, "keep-gps")).toEqual(hidden)
  })

  test("several XMP packets in one file are all blanked", () => {
    const two = F.jpeg({ before: [F.jpegXmp(F.xmpPacket({ gps: true })), F.jpegXmp(F.xmpPacket({ city: true }))] })
    const out = clean(two, "keep")
    expect(out.length).toBe(two.length)
    expect(text(out)).not.toContain("GPS")
    expect(text(out)).not.toContain("Pittsburgh")
  })
})

describe("keep-gps", () => {
  test("returns located files unchanged", () => {
    for (const [, bytes] of F.metadataCorpus()) expect(clean(bytes, "keep-gps")).toEqual(bytes)
  })
})

describe("other types and the digest", () => {
  test("originalSha256 is the hex SHA-256 of the input", () => {
    const bytes = F.cameraJpeg({ gps: true })
    const result = Effect.runSync(sanitize(bytes))
    expect(result.originalSha256).toBe(createHash("sha256").update(bytes).digest("hex"))
  })

  test("non-media files come back unchanged", () => {
    expect(Effect.runSync(sanitize(F.PDF))).toMatchObject({ kind: "clean", bytes: F.PDF, mime: "application/pdf" })
    expect(Effect.runSync(sanitize(F.TEXT))).toMatchObject({ kind: "clean", bytes: F.TEXT, mime: "application/octet-stream" })
  })

  test("MP4 goes to the MP4 sanitizer", () => {
    const result = Effect.runSync(sanitize(F.mp4()))
    expect(result).toMatchObject({ kind: "clean", mime: "video/mp4" })
  })

  test("an invalid image fails with its MediaError", () => {
    const exit = run(F.jpeg().subarray(0, 10), "keep-gps")
    expect(Exit.isFailure(exit)).toBe(true)
    expectMediaFailure(exit, "truncated")
  })
})

/** Seeded PRNG (mulberry32). */
const prng = (seed: number) => () => {
  seed = (seed + 0x6d2b79f5) | 0
  let t = Math.imul(seed ^ (seed >>> 15), 1 | seed)
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296
}

const mutate = (bytes: Uint8Array, rand: () => number): Uint8Array => {
  const pick = (n: number): number => Math.floor(rand() * n)
  const op = pick(4)
  if (op === 0 && bytes.length > 0) {
    const out = bytes.slice()
    for (let k = 1 + pick(4); k > 0; k--) out[pick(out.length)] = pick(256)
    return out
  }
  if (op === 1) return bytes.subarray(0, pick(bytes.length + 1))
  if (op === 2) return F.bytes(bytes, Array.from({ length: 1 + pick(16) }, () => pick(256)))
  // Splice a random run into the middle.
  const at = pick(bytes.length + 1)
  return F.bytes(bytes.subarray(0, at), Array.from({ length: 1 + pick(8) }, () => pick(256)), bytes.subarray(at))
}

describe("mutation fuzz", () => {
  test("sanitize and the validators only ever fail with MediaError", () => {
    let seed = 1
    for (const [name, original] of images()) {
      const rand = prng(seed++)
      for (let round = 0; round < 200; round++) {
        const bytes = mutate(original, rand)
        for (const mode of MODES) {
          expectMediaFailure(run(bytes, mode), `${name} #${round} ${mode}`)
          const validate = VALIDATORS[sniff(bytes)?.mime ?? ""]
          if (validate === undefined) continue
          try {
            validate(bytes, mode)
          } catch (error) {
            expect([name, round, mode, error instanceof MediaError]).toEqual([name, round, mode, true])
          }
        }
      }
    }
  }, 60_000)
})

describe("reencodeUpright", () => {
  const fakeEnv = (opts: { context?: boolean; fail?: boolean } = {}) => {
    const calls: string[] = []
    const env: CanvasEnv = {
      createImageBitmap: async (blob, o) => {
        calls.push(`decode ${blob.type} ${blob.size} ${o.imageOrientation}`)
        if (opts.fail) throw new Error("decode failed")
        return { width: 4, height: 3, close: () => calls.push("close") }
      },
      makeCanvas: (w, h) => {
        calls.push(`canvas ${w}x${h}`)
        return {
          getContext: () => (opts.context === false ? null : { drawImage: (_img, x, y) => calls.push(`draw ${x},${y}`) }),
          convertToBlob: async (o) => {
            calls.push(`encode ${o.type} ${o.quality ?? "-"}`)
            return new Blob([new Uint8Array([1, 2, 3])], { type: o.type })
          },
        }
      },
    }
    return { env, calls }
  }

  test("decodes with the orientation applied, draws upright and encodes", async () => {
    const { env, calls } = fakeEnv()
    const bytes = F.cameraJpeg({ orientation: 6 })
    const out = await Effect.runPromise(reencodeUpright(bytes, "image/jpeg", env))
    expect(out).toEqual(new Uint8Array([1, 2, 3]))
    expect(calls).toEqual([`decode image/jpeg ${bytes.length} from-image`, "canvas 4x3", "draw 0,0", "encode image/jpeg 0.92", "close"])
  })

  test("GIF re-encodes as PNG", () => {
    expect(reencodeMime("image/gif")).toBe("image/png")
    expect(reencodeMime("image/webp")).toBe("image/webp")
  })

  test("decode failure and a missing context are invalid image", async () => {
    for (const opts of [{ fail: true }, { context: false }]) {
      const exit = await Effect.runPromiseExit(reencodeUpright(F.jpeg(), "image/jpeg", fakeEnv(opts).env))
      expect(Exit.isFailure(exit) && Cause.squash(exit.cause)).toMatchObject({ status: 422, message: "invalid image" })
    }
  })
})

const crc32 = (bytes: Uint8Array): number => {
  let c = 0xffffffff
  for (const b of bytes) {
    c ^= b
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1
  }
  return (c ^ 0xffffffff) >>> 0
}
