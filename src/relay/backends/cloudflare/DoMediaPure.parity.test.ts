/**
 * Differential test: blossom-effect's pure media helpers (paths, range, body,
 * imeta) against the frozen copy of the original DO relay code
 * (`DoMedia.legacy.ts`). Over generated corpora, both sides must return equal
 * values or throw the same (status, message). Non-exported legacy helpers
 * (`isLocalMediaUrl`, `hashInMediaUrl`, `extInMediaUrl`, `isWellFormedMime`,
 * `isSafeExt`) are compared through the exported functions that use them.
 */
import { describe, expect, test } from "vite-plus/test"
import { readBounded as newReadBounded } from "blossom-effect/body"
import { validateImetaTags as newValidate, verifyImetaBlobs as newVerify } from "blossom-effect/imeta"
import { isMediaRoute as newIsMediaRoute, mediaBasesFromRelayUrls as newBases, parseMediaPath as newParse } from "blossom-effect/paths"
import { MAX_RANGE_CHUNK, parseByteRange as newRange } from "blossom-effect/range"
import {
  isMediaRoute as oldIsMediaRoute,
  mediaBasesFromRelayUrls as oldBases,
  parseByteRange as oldRange,
  parseMediaPath as oldParse,
  readBounded as oldReadBounded,
  validateImetaTags as oldValidate,
  verifyImetaBlobs as oldVerify,
  type MediaBucket,
  type MediaObjectHead,
} from "./DoMedia.legacy.js"

type Outcome = { readonly ok: unknown } | { readonly status: unknown; readonly message: string }

const outcome = (run: () => unknown): Outcome => {
  try {
    return { ok: run() }
  } catch (error) {
    const e = error as { status?: unknown; message: string }
    return { status: e.status, message: e.message }
  }
}

const outcomeAsync = async (run: () => Promise<unknown>): Promise<Outcome> => {
  try {
    return { ok: await run() }
  } catch (error) {
    const e = error as { status?: unknown; message: string }
    return { status: e.status, message: e.message }
  }
}

/** Deterministic PRNG (mulberry32). */
const rng = (seed: number): (() => number) => {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}
const pick = <A>(r: () => number, xs: readonly A[]): A => xs[Math.floor(r() * xs.length)] as A

const SHA = "a".repeat(64)
const SHA2 = "0123456789abcdef".repeat(4)
const HASHES = [SHA, SHA2, SHA.toUpperCase(), SHA.slice(0, 63), `${SHA}0`, `${SHA.slice(0, 63)}g`, "", "nothex"]
const EXTS = ["", "jpg", "png", "mp4", "JPG", "thumb", "abcdefgh", "abcdefghi", "j-g", "a b", "%2e", "?", "#x", "pdf", "webp"]

describe("pure media parity: blossom-effect vs DoMedia.legacy", () => {
  test("parseMediaPath over hash x ext x thumb segments", () => {
    const segments: string[] = []
    for (const h of HASHES) {
      segments.push(h, `.${h}`)
      for (const e of EXTS) {
        segments.push(`${h}.${e}`, `${h}.${e}.jpg`, `${h}.thumb.${e}`, `${h}.${e}.${e}`, `${h}.thumb.jpg.${e}`)
      }
    }
    expect(segments.length).toBeGreaterThan(500)
    for (const s of segments) expect(outcome(() => newParse(s)), s).toEqual(outcome(() => oldParse(s)))
  })

  test("parseByteRange over range headers x totals", () => {
    const nums = ["", "0", "1", "5", "99", "100", "999", "1000", "1001", "16777216", "9007199254740993", "00", "1e3"]
    const headers: string[] = ["", "bytes=", "bytes=-", "bytes=0-1,2-3", "items=0-1", " bytes=0-1", "bytes=0-1 ", "bytes=+1-2", "bytes=1.5-2", "bytes=a-b", "BYTES=0-1"]
    for (const a of nums) for (const b of nums) headers.push(`bytes=${a}-${b}`)
    const totals = [0, 1, 5, 100, 1000, MAX_RANGE_CHUNK, MAX_RANGE_CHUNK * 3 + 7]
    for (const h of headers) {
      for (const t of totals) expect(outcome(() => newRange(h, t)), `${h} / ${t}`).toEqual(outcome(() => oldRange(h, t)))
    }
  })

  test("isMediaRoute over method x path", () => {
    const methods = ["GET", "HEAD", "PUT", "POST", "DELETE", "OPTIONS", "get", "put", ""]
    const paths = ["/upload", "/media/upload", "/media/", "/media", `/media/${SHA}`, `/media/${SHA}.jpg`, "/", "/uploads", "/upload/", "/x/media/", "media/"]
    for (const m of methods) for (const p of paths) expect(newIsMediaRoute(m, p), `${m} ${p}`).toBe(oldIsMediaRoute(m, p))
  })

  test("mediaBasesFromRelayUrls over relay URL lists", () => {
    const urls = [
      "wss://relay.test",
      "ws://relay.test:7777/",
      "https://relay.test:443/x",
      "http://relay.test:80",
      "wss://RELAY.test/path?q#f",
      "ftp://relay.test",
      "not a url",
      "",
      "wss://[::1]:8080",
      "wss://user:pw@relay.test",
    ]
    const r = rng(7)
    const lists: string[][] = [[], urls, ...urls.map((u) => [u])]
    for (let i = 0; i < 200; i++) lists.push(Array.from({ length: Math.floor(r() * 5) }, () => pick(r, urls)))
    for (const list of lists) expect(newBases(list), list.join(",")).toEqual(oldBases(list))
  })

  const BASES = ["http://relay.test/media", "https://relay.test/media"]
  const URLS = [
    `/media/${SHA}.jpg`,
    `/media/${SHA}.png`,
    `/media/${SHA}.mp4`,
    `/media/${SHA}.pdf`,
    `/media/${SHA}.thumb.jpg`,
    `/media/${SHA}`,
    `/media/${SHA2}.jpg`,
    `/media/${SHA2}.thumb.jpg`,
    `http://relay.test/media/${SHA}.jpg`,
    `https://relay.test/media/${SHA}.webp`,
    `https://evil.test/media/${SHA}.jpg`,
    `/media/${SHA}.jpg?x=1`,
    `/media/${SHA}.JPG`,
    `/media/${SHA}.%6a`,
    "/media/nothex.png",
    "",
  ]
  const VALUES: Record<string, string[]> = {
    url: URLS,
    m: ["image/jpeg", "image/png", "video/mp4", "application/pdf", "image", "image/ jpeg", "", `a/${"b".repeat(260)}`],
    x: [SHA, SHA2, SHA.toUpperCase(), "", "abc"],
    size: ["347", "0", "-1", "1.5", "", "10"],
    dim: ["1x1", ""],
    blurhash: ["abc"],
    alt: ["hi", ""],
    thumb: URLS,
    fallback: ["https://x", ""],
    duration: ["3.5", "3.55", "3.7", "0", "", "Infinity", "abc", "1e1"],
    bitrate: ["1000", "0", "1.5", ""],
    image: URLS,
    filename: ["clip.mp4", "", "a/b", "a\\b", "a\u0001b", "f".repeat(256)],
    foo: ["bar"],
  }
  const KEYS = Object.keys(VALUES)

  const baseTags = (ext: string, m: string): string[] => [`url /media/${SHA}.${ext}`, `m ${m}`, `x ${SHA}`, "size 347"]
  const seeds: string[][] = [
    ["imeta", ...baseTags("jpg", "image/jpeg")],
    ["imeta", ...baseTags("mp4", "video/mp4"), "duration 3.5", "bitrate 1000", `image /media/${SHA2}.png`],
    ["imeta", ...baseTags("jpg", "image/jpeg"), `thumb /media/${SHA}.thumb.jpg`, "fallback a", "fallback b", "filename a.jpg"],
    ["imeta", ...baseTags("pdf", "application/pdf")],
  ]

  /** Seeds, every single-part mutation of each seed, and random tag arrays. */
  const imetaCorpus = (): string[][][] => {
    const corpus: string[][][] = [[], [["e", "x"]], [["imeta"]]]
    for (const seed of seeds) {
      corpus.push([seed])
      for (let i = 1; i < seed.length; i++) {
        corpus.push([[...seed.slice(0, i), ...seed.slice(i + 1)]])
        const key = (seed[i] ?? "").split(" ")[0] ?? ""
        for (const v of VALUES[key] ?? []) corpus.push([seed.map((p, j) => (j === i ? `${key} ${v}` : p))])
        corpus.push([[...seed, seed[i] ?? ""]])
        corpus.push([seed.map((p, j) => (j === i ? key : p))])
      }
      for (const key of KEYS) for (const v of VALUES[key] ?? []) corpus.push([[...seed, `${key} ${v}`]])
    }
    const r = rng(42)
    for (let i = 0; i < 1500; i++) {
      const tags: string[][] = []
      const n = 1 + Math.floor(r() * 3)
      for (let t = 0; t < n; t++) {
        const tag = r() < 0.5 ? [...pick(r, seeds)] : ["imeta"]
        const extra = Math.floor(r() * 6)
        for (let k = 0; k < extra; k++) {
          const key = pick(r, KEYS)
          tag.splice(1 + Math.floor(r() * tag.length), 0, `${key} ${pick(r, VALUES[key] ?? [""])}`)
        }
        if (r() < 0.05) tag[0] = "e"
        tags.push(tag)
      }
      corpus.push(tags)
    }
    return corpus
  }
  const corpus = imetaCorpus()

  test("validateImetaTags over seeds, mutations and random tag arrays", () => {
    expect(corpus.length).toBeGreaterThan(1500)
    for (const tags of corpus) {
      for (const bases of [[], BASES]) {
        expect(newValidate(tags, bases), JSON.stringify(tags)).toBe(oldValidate(tags, bases))
      }
    }
  })

  test("verifyImetaBlobs over the same tags x bucket contents", async () => {
    const head = (key: string, size: number, meta?: Record<string, string>): MediaObjectHead =>
      meta === undefined ? { key, size } : { key, size, customMetadata: meta }
    const buckets: MediaObjectHead[][] = [
      [],
      [head(`${SHA}.jpg`, 347, { mime: "image/jpeg", ext: "jpg" })],
      [head(`${SHA}.jpg`, 347)],
      [head(`${SHA}.mp4`, 347, { mime: "video/mp4", ext: "mp4", duration: "3.5" }), head(`${SHA2}.png`, 10, { mime: "image/png", ext: "png" })],
      [head(`${SHA}.mp4`, 10, { mime: "video/mp4", ext: "mp4" }), head(`${SHA2}.mp4`, 10, { mime: "video/mp4", ext: "mp4" })],
      [head(`${SHA}.pdf`, 347, { mime: "application/pdf", ext: "pdf" }), head(`${SHA2}.jpg`, 1, { mime: "image/jpeg", ext: "jpg" })],
    ]
    const bucketOf = (objects: MediaObjectHead[]): MediaBucket => ({
      head: async (key) => objects.find((o) => o.key === key) ?? null,
      get: async () => null,
      put: async () => undefined,
      list: async (options) => ({
        objects: objects.filter((o) => o.key.startsWith(options?.prefix ?? "")).slice(0, options?.limit ?? 1000),
      }),
    })
    for (const objects of buckets) {
      const bucket = bucketOf(objects)
      for (const tags of corpus) {
        const imeta = tags.filter((t) => t[0] === "imeta")
        const got = await outcomeAsync(() => newVerify(imeta, bucket))
        const want = await outcomeAsync(() => oldVerify(imeta, bucket))
        expect(got, JSON.stringify(imeta)).toEqual(want)
      }
    }
  })

  test("readBounded over body sizes around the cap x chunk splits", async () => {
    const streamOf = (bytes: Uint8Array, splits: number[]): ReadableStream<Uint8Array> =>
      new ReadableStream<Uint8Array>({
        start(c) {
          let at = 0
          for (const s of splits) {
            c.enqueue(bytes.slice(at, Math.min(s, bytes.length)))
            at = Math.min(s, bytes.length)
          }
          c.enqueue(bytes.slice(at))
          c.close()
        },
      })
    const cap = 100
    const r = rng(9)
    let cases = 0
    for (const size of [0, 1, 50, 99, 100, 101, 150, 200]) {
      const bytes = Uint8Array.from({ length: size }, (_, i) => (i * 31) & 0xff)
      const splitSets: number[][] = [[], [1], [size >> 1], [cap], [cap + 1], [0, 0]]
      for (let i = 0; i < 10; i++) {
        splitSets.push(Array.from({ length: 1 + Math.floor(r() * 4) }, () => Math.floor(r() * (size + 1))).sort((a, b) => a - b))
      }
      for (const splits of splitSets) {
        for (const max of [cap, 0, size]) {
          const norm = (o: Outcome): Outcome => ("ok" in o ? { ok: Array.from(o.ok as Uint8Array) } : o)
          const got = norm(await outcomeAsync(() => newReadBounded(streamOf(bytes, splits), max)))
          const want = norm(await outcomeAsync(() => oldReadBounded(streamOf(bytes, splits), max)))
          expect(got, `${size} ${splits.join(",")} ${max}`).toEqual(want)
          cases++
        }
      }
    }
    expect(await outcomeAsync(() => newReadBounded(null, 0))).toEqual(await outcomeAsync(() => oldReadBounded(null, 0)))
    expect(cases).toBeGreaterThan(300)
  })
})
