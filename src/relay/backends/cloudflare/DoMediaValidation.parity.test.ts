/**
 * Differential test: the validators moved into `blossom-effect/validate` must
 * decide exactly as the frozen relay copy (`DoMediaValidation.legacy.ts`) does.
 * Every hand-built fixture, every truncation of it and every single-byte flip
 * of it goes through both, and the results (or the thrown status and message)
 * must be identical.
 */
import { describe, expect, test } from "vite-plus/test"
import * as next from "blossom-effect/validate"
import * as legacy from "./DoMediaValidation.legacy.js"
import { corpus } from "../../../../packages/blossom-effect/test/fixtures/media.js"

type Validation = typeof legacy | typeof next

/** Legacy `classify`, copied from DoMedia.legacy.ts (not exported there), over a given module's validators. */
const classifyWith = (v: Validation) => (bytes: Uint8Array, legacyRoute: boolean, maxBytes: number) => {
  const kind = v.sniff(bytes.subarray(0, 4096))
  if (kind?.mime === "video/mp4" || v.looksLikeIsoBmff(bytes.subarray(0, 4096))) {
    const meta = v.validateMp4(bytes, maxBytes)
    return {
      sniffed: { mime: "video/mp4", ext: "mp4" },
      extra: { duration: String(meta.durationSecs), dim: `${meta.width}x${meta.height}` },
    }
  }
  const full = v.sniff(bytes)
  if (full !== undefined && full.mime.startsWith("image/") && ["image/jpeg", "image/png", "image/gif", "image/webp"].includes(full.mime)) {
    const { sniffed, dim } = v.validateImage(bytes, full, maxBytes)
    return { sniffed, extra: { dim } }
  }
  if (legacyRoute) throw new v.MediaError(415, `disallowed content type: ${full?.mime ?? "application/octet-stream"}`)
  return { sniffed: v.validateFileContent(bytes, maxBytes), extra: {} }
}

const MAX = legacy.DEFAULT_MAX_UPLOAD_BYTES
const KINDS = [
  { mime: "image/jpeg", ext: "jpg" },
  { mime: "image/png", ext: "png" },
  { mime: "image/gif", ext: "gif" },
  { mime: "image/webp", ext: "webp" },
  { mime: "image/svg+xml", ext: "svg" },
]

/** What one call did: its value, or the class name, status and message it threw. */
const run = (v: Validation, call: () => unknown): unknown => {
  try {
    return { ok: call() }
  } catch (error) {
    if (error instanceof v.MediaError) return { media: error.status, message: error.message }
    if (error instanceof Error) return { threw: error.constructor.name, message: error.message }
    return { threw: String(error) }
  }
}

/** Every decision the validation module makes about `bytes`. */
const decisions = (v: Validation, bytes: Uint8Array, maxBytes: number): unknown[] => {
  const classify = v === next ? next.classify : classifyWith(v)
  return [
    run(v, () => v.sniff(bytes)),
    run(v, () => v.looksLikeIsoBmff(bytes)),
    run(v, () => v.looksLikeMp4(bytes)),
    run(v, () => v.validateFileContent(bytes, maxBytes)),
    ...KINDS.map((kind) => run(v, () => v.validateImage(bytes, kind, maxBytes))),
    run(v, () => v.validateMp4(bytes, maxBytes)),
    run(v, () => classify(bytes, false, maxBytes)),
    run(v, () => classify(bytes, true, maxBytes)),
  ]
}

const mutations = (bytes: Uint8Array): Uint8Array[] => {
  const out: Uint8Array[] = []
  for (let n = 0; n < bytes.length; n++) out.push(bytes.subarray(0, n))
  for (let i = 0; i < bytes.length; i++) {
    for (const mask of [0x01, 0x80, 0xff]) {
      const flipped = Uint8Array.from(bytes)
      flipped[i] = (flipped[i] ?? 0) ^ mask
      out.push(flipped)
    }
  }
  return out
}

describe("blossom-effect/validate matches DoMediaValidation.legacy", () => {
  test("the public surface is the same", () => {
    expect(next.BUZZ_LIMITS).toEqual(legacy.BUZZ_LIMITS)
    expect(next.DEFAULT_MAX_UPLOAD_BYTES).toBe(legacy.DEFAULT_MAX_UPLOAD_BYTES)
    for (const f of ["invalidImage", "metadataForbidden", "unauthorized"] as const) {
      const a = legacy[f]()
      const b = next[f]()
      expect([b.status, b.message]).toEqual([a.status, a.message])
    }
    for (const value of ["", "jpg", "JPG", "mp4", "abcdefgh", "abcdefghi", "a.b", "image/png", "video/mp4", "application/pdf", "text/html"]) {
      expect(next.isSafeExt(value)).toBe(legacy.isSafeExt(value))
      expect(next.serveInline(value)).toBe(legacy.serveInline(value))
    }
  })

  test.each(corpus())("%s and its truncations and byte flips", (_name, bytes) => {
    for (const maxBytes of [MAX, Math.max(0, bytes.length - 1)]) {
      expect(decisions(next, bytes, maxBytes)).toEqual(decisions(legacy, bytes, maxBytes))
    }
    for (const input of mutations(bytes)) {
      expect(decisions(next, input, MAX)).toEqual(decisions(legacy, input, MAX))
    }
  })
})
