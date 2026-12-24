import { describe, expect, test } from "vite-plus/test"
import {
  BUZZ_LIMITS,
  classify,
  DEFAULT_MAX_UPLOAD_BYTES,
  isSafeExt,
  looksLikeIsoBmff,
  looksLikeMp4,
  MediaError,
  serveInline,
  sniff,
  validateFileContent,
  validateImage,
  validateMp4,
} from "../src/validate/index.js"
import * as F from "./fixtures/media.js"

const MAX = DEFAULT_MAX_UPLOAD_BYTES

/** The (status, message) a call throws, or "ok". */
const outcome = (run: () => unknown): string | [number, string] => {
  try {
    run()
    return "ok"
  } catch (error) {
    if (!(error instanceof MediaError)) throw error
    return [error.status, error.message]
  }
}

const image = (bytes: Uint8Array, maxBytes = MAX) => {
  const kind = sniff(bytes)
  if (kind === undefined) throw new Error("fixture does not sniff")
  return validateImage(bytes, kind, maxBytes)
}

const META: [number, string] = [422, "metadata forbidden"]
const INVALID_IMAGE: [number, string] = [422, "invalid image"]
const INVALID_VIDEO: [number, string] = [422, "invalid video"]
const TOO_LARGE: [number, string] = [413, "file too large"]
const BOMB: [number, string] = [413, "image dimensions too large"]

describe("sniff", () => {
  test.each([
    ["jpeg", F.jpeg(), "image/jpeg", "jpg"],
    ["png", F.png(), "image/png", "png"],
    ["gif", F.gif(), "image/gif", "gif"],
    ["webp", F.webpSimple(), "image/webp", "webp"],
    ["mp4", F.mp4(), "video/mp4", "mp4"],
    ["mov", F.MOV, "video/quicktime", "mov"],
    ["m4a", F.M4A, "audio/m4a", "m4a"],
    ["heic", F.HEIC, "application/iso-bmff", "bin"],
    ["wav", F.WAV, "audio/x-wav", "wav"],
    ["mp3", F.MP3, "audio/mpeg", "mp3"],
    ["flac", F.FLAC, "audio/x-flac", "flac"],
    ["ogg", F.OGG, "audio/ogg", "ogg"],
    ["webm", F.WEBM, "video/webm", "webm"],
    ["pdf", F.PDF, "application/pdf", "pdf"],
    ["zip", F.ZIP, "application/zip", "zip"],
    ["gzip", F.GZIP, "application/gzip", "gz"],
    ["elf", F.ELF, "application/x-executable", "elf"],
    ["pe", F.PE, "application/vnd.microsoft.portable-executable", "exe"],
    ["macho", F.MACHO, "application/x-mach-binary", "macho"],
    ["xml", F.XML, "text/xml", "xml"],
    ["html", F.HTML, "text/html", "html"],
  ])("%s", (_name, bytes, mime, ext) => {
    expect(sniff(bytes)).toEqual({ mime, ext })
  })

  test("unknown bytes sniff to undefined", () => {
    expect(sniff(F.TEXT)).toBeUndefined()
    expect(sniff(new Uint8Array(0))).toBeUndefined()
    expect(sniff(F.bytes("<html5>"))).toBeUndefined()
  })

  test("ISO-BMFF detection", () => {
    expect(looksLikeIsoBmff(F.HEIC)).toBe(true)
    expect(looksLikeMp4(F.HEIC)).toBe(false)
    expect(looksLikeMp4(F.mp4())).toBe(true)
    expect(looksLikeIsoBmff(F.PDF)).toBe(false)
  })
})

describe("policy helpers", () => {
  test("serveInline and isSafeExt", () => {
    expect(serveInline("image/png")).toBe(true)
    expect(serveInline("video/mp4")).toBe(true)
    expect(serveInline("application/pdf")).toBe(false)
    expect(isSafeExt("jpg")).toBe(true)
    expect(isSafeExt("JPG")).toBe(false)
    expect(isSafeExt("abcdefghi")).toBe(false)
    expect(isSafeExt("")).toBe(false)
  })

  test("limits", () => {
    expect(BUZZ_LIMITS).toEqual({ image: 50 * 1024 * 1024, gif: 10 * 1024 * 1024, video: 500 * 1024 * 1024, file: 100 * 1024 * 1024 })
    expect(DEFAULT_MAX_UPLOAD_BYTES).toBe(32 * 1024 * 1024)
  })
})

describe("validateFileContent", () => {
  test("accepts documents and opaque bytes", () => {
    expect(validateFileContent(F.PDF, MAX)).toEqual({ mime: "application/pdf", ext: "pdf" })
    expect(validateFileContent(F.ZIP, MAX)).toEqual({ mime: "application/zip", ext: "zip" })
    expect(validateFileContent(F.TEXT, MAX)).toEqual({ mime: "application/octet-stream", ext: "bin" })
  })

  test.each([
    ["elf", F.ELF, "application/x-executable"],
    ["pe", F.PE, "application/vnd.microsoft.portable-executable"],
    ["macho", F.MACHO, "application/x-mach-binary"],
    ["jpeg", F.jpeg(), "image/jpeg"],
    ["wav", F.WAV, "audio/x-wav"],
    ["webm", F.WEBM, "video/webm"],
    ["mp4", F.mp4(), "video/mp4"],
    ["heic", F.HEIC, "application/iso-bmff"],
  ])("refuses %s with 415", (_name, bytes, mime) => {
    expect(outcome(() => validateFileContent(bytes, MAX))).toEqual([415, `disallowed content type: ${mime}`])
  })

  test("413 over the cap", () => {
    expect(outcome(() => validateFileContent(F.PDF, F.PDF.length - 1))).toEqual(TOO_LARGE)
  })
})

describe("validateImage", () => {
  test("refuses a non-raster kind with 415", () => {
    expect(outcome(() => validateImage(F.PDF, { mime: "image/svg+xml", ext: "svg" }, MAX))).toEqual([
      415,
      "disallowed content type: image/svg+xml",
    ])
  })

  describe("JPEG", () => {
    test("accepts JFIF and Adobe headers", () => {
      expect(image(F.jpeg({ width: 3, height: 2 }))).toEqual({ sniffed: { mime: "image/jpeg", ext: "jpg" }, dim: "3x2" })
      expect(image(F.jpeg({ before: [F.JFIF_APP0, F.JPEG_ADOBE] })).dim).toBe("1x1")
      expect(image(F.jpeg({ before: [] })).dim).toBe("1x1")
    })

    test.each([
      ["EXIF APP1", F.jpeg({ before: [F.JFIF_APP0, F.JPEG_EXIF_APP1] })],
      ["comment", F.jpeg({ before: [F.JPEG_COMMENT] })],
      ["JFIF thumbnail", F.jpeg({ before: [F.JFIF_BAD_THUMB] })],
      ["bytes after EOI", F.jpeg({ trailing: F.bytes([0]) })],
    ])("metadata forbidden: %s", (_name, bytes) => {
      expect(outcome(() => image(bytes))).toEqual(META)
    })

    test("truncated is invalid", () => {
      const good = F.jpeg()
      expect(outcome(() => image(good.subarray(0, good.length - 2)))).toEqual(INVALID_IMAGE)
      expect(outcome(() => image(good.subarray(0, 10)))).toEqual(INVALID_IMAGE)
    })

    test("pixel bomb and size cap", () => {
      expect(outcome(() => image(F.jpeg({ width: 10000, height: 10000 })))).toEqual(BOMB)
      expect(outcome(() => image(F.jpeg({ width: 5000, height: 5000 })))).toBe("ok")
      const good = F.jpeg()
      expect(outcome(() => image(good, good.length - 1))).toEqual(TOO_LARGE)
    })
  })

  describe("PNG", () => {
    test("accepts critical, rendering and one snapshot chunk", () => {
      expect(image(F.png({ width: 7, height: 9 })).dim).toBe("7x9")
      expect(image(F.png({ extra: [F.pngChunk("gAMA", [0, 0, 0xb1, 0x8f])] })).dim).toBe("1x1")
      expect(image(F.png({ extra: [F.pngChunk("tEXt", F.bytes("buzz_team_snapshot\0{}"))] })).dim).toBe("1x1")
    })

    test.each([
      ["tEXt", [F.pngChunk("tEXt", F.bytes("Comment\0hi"))]],
      ["two snapshots", [F.pngChunk("tEXt", F.bytes("buzz_agent_snapshot\0a")), F.pngChunk("tEXt", F.bytes("buzz_agent_snapshot\0b"))]],
      ["eXIf", [F.pngChunk("eXIf", [0x4d, 0x4d])]],
      ["iCCP", [F.pngChunk("iCCP", F.bytes("x\0\0"))]],
      ["tIME", [F.pngChunk("tIME", new Uint8Array(7))]],
    ])("metadata forbidden: %s", (_name, extra) => {
      expect(outcome(() => image(F.png({ extra })))).toEqual(META)
    })

    test("trailing bytes, truncation, bomb, cap", () => {
      expect(outcome(() => image(F.png({ trailing: F.bytes([0]) })))).toEqual(META)
      const good = F.png()
      expect(outcome(() => image(good.subarray(0, good.length - 1)))).toEqual(INVALID_IMAGE)
      expect(outcome(() => image(F.png({ width: 6000, height: 6000 })))).toEqual(BOMB)
      expect(outcome(() => image(good, good.length - 1))).toEqual(TOO_LARGE)
    })
  })

  describe("WebP", () => {
    test("accepts simple lossy, lossless, VP8X and animated", () => {
      expect(image(F.webpSimple(3, 2))).toEqual({ sniffed: { mime: "image/webp", ext: "webp" }, dim: "3x2" })
      expect(image(F.riff([F.vp8l(4, 5)])).dim).toBe("4x5")
      expect(image(F.webpExtended()).dim).toBe("2x3")
      expect(image(F.webpAnimated()).dim).toBe("1x1")
    })

    test.each([
      ["ICC flag", F.webpExtended(0x30)],
      ["EXIF flag", F.webpExtended(0x18)],
      ["XMP flag", F.webpExtended(0x14)],
      ["EXIF chunk", F.webpExtended(0x10, [F.riffChunk("EXIF", [1, 2])])],
      ["XMP in a frame", F.webpAnimated([F.vp8(), F.riffChunk("XMP ", [1])])],
      ["RIFF size mismatch", F.riff([F.vp8()], 2)],
    ])("metadata forbidden: %s", (_name, bytes) => {
      expect(outcome(() => image(bytes))).toEqual(META)
    })

    test("invalid frames and truncation", () => {
      expect(outcome(() => image(F.webpAnimated([F.riffChunk("ALPH", [0])])))).toEqual(INVALID_IMAGE)
      expect(outcome(() => image(F.webpAnimated([F.vp8(), F.vp8()])))).toEqual(INVALID_IMAGE)
      const bad = F.riff([F.riffChunk("VP8 ", [1, 2])])
      expect(outcome(() => image(bad))).toEqual(INVALID_IMAGE)
    })

    test("pixel bomb and cap", () => {
      expect(outcome(() => image(F.webpSimple(16000, 16000)))).toEqual(BOMB)
      const good = F.webpSimple()
      expect(outcome(() => image(good, good.length - 1))).toEqual(TOO_LARGE)
    })
  })

  describe("GIF", () => {
    test("accepts GIF89a with GCE and looping, and GIF87a", () => {
      expect(image(F.gif({ width: 4, height: 6 }))).toEqual({ sniffed: { mime: "image/gif", ext: "gif" }, dim: "4x6" })
      expect(image(F.gif({ ext: [F.GIF_NETSCAPE, F.bytes(F.GIF_GCE)] })).dim).toBe("1x1")
      expect(image(F.gif({ sig: "GIF87a", ext: [] })).dim).toBe("1x1")
    })

    test.each([
      ["comment", F.gif({ ext: [F.GIF_COMMENT] })],
      ["XMP app extension", F.gif({ ext: [F.GIF_XMP] })],
      ["bytes after the trailer", F.gif({ trailing: F.bytes([0]) })],
    ])("metadata forbidden: %s", (_name, bytes) => {
      expect(outcome(() => image(bytes))).toEqual(META)
    })

    test("truncation, bomb, cap", () => {
      const good = F.gif()
      expect(outcome(() => image(good.subarray(0, good.length - 1)))).toEqual(INVALID_IMAGE)
      expect(outcome(() => image(good.subarray(0, 12)))).toEqual(INVALID_IMAGE)
      expect(outcome(() => image(F.gif({ width: 65535, height: 65535 })))).toEqual(BOMB)
      expect(outcome(() => image(good, good.length - 1))).toEqual(TOO_LARGE)
    })
  })
})

describe("validateMp4", () => {
  test("accepts a fast-start H.264/AAC file", () => {
    expect(validateMp4(F.mp4(), MAX)).toEqual({ durationSecs: 2.5, width: 320, height: 240, hasAudio: true })
    expect(validateMp4(F.mp4({ moov: F.moov([F.trak()]) }), MAX)).toMatchObject({ hasAudio: false })
    expect(validateMp4(F.mp4({ moov: F.moov([F.trak()], [F.box("udta", F.EMPTY_UDTA_BODY)]) }), MAX).width).toBe(320)
  })

  test.each([
    ["udta with GPS", F.mp4({ moov: F.moov([F.trak()], [F.box("udta", F.box("©xyz", "+40.0-074.0/"))]) })],
    ["meta box", F.mp4({ moov: F.moov([F.trak()], [F.box("meta", [0, 0, 0, 0])]) })],
    ["top-level uuid", F.mp4({ tail: [F.box("uuid", new Uint8Array(16))] })],
    ["two video tracks", F.mp4({ moov: F.moov([F.trak(), F.trak()]) })],
    ["two audio tracks", F.mp4({ moov: F.moov([F.trak(), F.trak(F.AUDIO), F.trak(F.AUDIO)]) })],
    ["text track", F.mp4({ moov: F.moov([F.trak(), F.trak({ handler: "text", codec: "tx3g" })]) })],
  ])("metadata forbidden: %s", (_name, bytes) => {
    expect(outcome(() => validateMp4(bytes, MAX))).toEqual(META)
  })

  test.each([
    ["moov after mdat", F.mp4({ moovLast: true }), [422, "moov atom must precede mdat"]],
    ["HEVC", F.mp4({ moov: F.moov([F.trak({ codec: "hev1" })]) }), [415, "wrong codec"]],
    ["Opus audio", F.mp4({ moov: F.moov([F.trak(), F.trak({ handler: "soun", codec: "Opus" })]) }), [415, "wrong codec"]],
    ["601 s", F.mp4({ moov: F.moov([F.trak({ duration: 601_000 })]) }), [422, "duration too long"]],
    ["4000x4000", F.mp4({ moov: F.moov([F.trak({ width: 4000, height: 4000 })]) }), [422, "resolution too high"]],
    ["audio only", F.mp4({ moov: F.moov([F.trak(F.AUDIO)]) }), [415, "disallowed content type: audio/mp4"]],
    ["QuickTime", F.MOV, [415, "unsupported container"]],
    ["timescale 0", F.mp4({ moov: F.moov([F.trak({ timescale: 0 })]) }), INVALID_VIDEO],
    ["mdat without moov", F.bytes(F.ftyp(), F.MDAT), [422, "moov atom must precede mdat"]],
    ["no moov", F.bytes(F.ftyp(), F.box("free", [0])), INVALID_VIDEO],
  ])("refuses %s", (_name, bytes, expected) => {
    expect(outcome(() => validateMp4(bytes, MAX))).toEqual(expected)
  })

  test("truncation is invalid and the cap is 413", () => {
    const good = F.mp4()
    expect(outcome(() => validateMp4(good.subarray(0, good.length - 3), MAX))).toEqual(INVALID_VIDEO)
    expect(outcome(() => validateMp4(good, good.length - 1))).toEqual(TOO_LARGE)
  })
})

describe("classify", () => {
  test("routes video, image and generic files from the bytes", () => {
    expect(classify(F.mp4(), false, MAX)).toEqual({ sniffed: { mime: "video/mp4", ext: "mp4" }, extra: { duration: "2.5", dim: "320x240" } })
    expect(classify(F.png({ width: 2, height: 3 }), true, MAX)).toEqual({ sniffed: { mime: "image/png", ext: "png" }, extra: { dim: "2x3" } })
    expect(classify(F.PDF, false, MAX)).toEqual({ sniffed: { mime: "application/pdf", ext: "pdf" }, extra: {} })
  })

  test("the legacy route takes only images and video", () => {
    expect(outcome(() => classify(F.PDF, true, MAX))).toEqual([415, "disallowed content type: application/pdf"])
    expect(outcome(() => classify(F.TEXT, true, MAX))).toEqual([415, "disallowed content type: application/octet-stream"])
  })

  test("any ISO-BMFF goes down the video path", () => {
    expect(outcome(() => classify(F.MOV, false, MAX))).toEqual([415, "unsupported container"])
    expect(outcome(() => classify(F.HEIC, false, MAX))).toEqual(INVALID_VIDEO)
  })
})
