import { describe, expect, test } from "vite-plus/test"
import { type ImetaBucket, type ImetaObjectHead, validateImetaTags, verifyImetaBlobs } from "../src/imeta.js"

const HOST = "relay.test"
const sha = "a".repeat(64)
const other = "b".repeat(64)
const bases = [`http://${HOST}/media`]
const tag = (...parts: string[]): string[][] => [["imeta", ...parts]]
const base = (ext = "jpg", m = "image/jpeg"): string[] => [`url http://${HOST}/media/${sha}.${ext}`, `m ${m}`, `x ${sha}`, "size 347"]

describe("validateImetaTags", () => {
  test("accepts a local blob and rejects external, incomplete and mismatched tags", () => {
    const good = tag(`url http://${HOST}/media/${sha}.jpg`, "m image/jpeg", `x ${sha}`, "size 347")
    expect(validateImetaTags(good, bases)).toBeUndefined()
    expect(validateImetaTags(tag(`url https://evil.com/media/${sha}.jpg`, "m image/jpeg", `x ${sha}`, "size 1"), bases)).toMatch(/local/)
    expect(validateImetaTags(tag(`url http://${HOST}/media/${sha}.jpg`), bases)).toMatch(/must include/)
    expect(validateImetaTags(tag(`url http://${HOST}/media/${sha}.png`, "m image/jpeg", `x ${sha}`, "size 1"), bases)).toMatch(/extension/)
  })

  test("accepts a full video tag and an empty list", () => {
    expect(validateImetaTags([], bases)).toBeUndefined()
    const video = tag(
      ...base("mp4", "video/mp4"),
      "duration 3.5",
      "bitrate 1000",
      `image /media/${other}.jpg`,
      `thumb /media/${sha}.thumb.jpg`,
      "filename clip.mp4",
      "fallback https://x",
      "fallback https://y",
      "dim 1x1",
      "blurhash abc",
      "alt hi"
    )
    expect(validateImetaTags(video, bases)).toBeUndefined()
  })

  const cases: Array<[string, string[][]]> = [
    ["only imeta tags allowed in media_tags", [["e", "x"]]],
    ["disallowed imeta key: foo", tag(...base(), "foo bar")],
    ["disallowed imeta key: ", tag(...base(), "")],
    ["duplicate imeta key: m", tag(...base(), "m image/jpeg")],
    ["imeta url must be a local /media/ path", tag(`url https://evil.com/media/${sha}.jpg`)],
    ["imeta url must not be a thumbnail path; use thumb field", tag(`url /media/${sha}.thumb.jpg`)],
    ["imeta m must be a valid MIME type", tag("m image")],
    ["imeta m must be a valid MIME type", tag("m image/ jpeg")],
    ["imeta m must be a valid MIME type", tag(`m image/${"j".repeat(260)}`)],
    ["imeta x must be a 64-char lowercase hex SHA-256", tag(`x ${sha.toUpperCase()}`)],
    ["imeta size must be a positive integer", tag("size 0")],
    ["imeta size must be a positive integer", tag("size -1")],
    ["imeta size must be a positive integer", tag("size 1.5")],
    ["imeta thumb must be a local .thumb.jpg path", tag(`thumb /media/${sha}.jpg`)],
    ["imeta thumb must be a local .thumb.jpg path", tag(`thumb https://evil.com/media/${sha}.thumb.jpg`)],
    ["imeta duration must be a positive finite number", tag("duration")],
    ["imeta duration must be a positive finite number", tag("duration 0")],
    ["imeta duration must be a positive finite number", tag("duration Infinity")],
    ["imeta duration must be a positive finite number", tag("duration abc")],
    ["imeta bitrate must be a positive integer", tag("bitrate 0")],
    ["imeta bitrate must be a positive integer", tag("bitrate 1.5")],
    ["imeta image must be a local /media/ path", tag("image https://evil.com/p.jpg")],
    ["imeta image must reference a standalone poster frame, not a thumbnail", tag(`image /media/${sha}.thumb.jpg`)],
    ["imeta image must reference an image file (jpg, png, gif, webp), not video", tag(`image /media/${sha}.mp4`)],
    ["imeta filename must be 1-255 chars", tag("filename")],
    ["imeta filename must be 1-255 chars", tag(`filename ${"f".repeat(256)}`)],
    ["imeta filename must not contain path separators or control characters", tag("filename a/b")],
    ["imeta filename must not contain path separators or control characters", tag("filename a\\b")],
    ["imeta filename must not contain path separators or control characters", tag("filename a\u0001b")],
    ["imeta filename must not contain path separators or control characters", tag("filename a\u007fb")],
    ["imeta tag must include url, m, x, and size", tag(`url /media/${sha}.jpg`, "m image/jpeg", `x ${sha}`)],
    ["imeta duration is only valid for video/mp4, not image/jpeg", tag(...base(), "duration 1")],
    ["imeta bitrate is only valid for video/mp4, not image/jpeg", tag(...base(), "bitrate 1")],
    ["imeta image is only valid for video/mp4, not image/jpeg", tag(...base(), `image /media/${other}.jpg`)],
    ["imeta url hash does not match x", tag(`url /media/${other}.jpg`, "m image/jpeg", `x ${sha}`, "size 1")],
    ["imeta url extension does not match m", tag(...base("png"))],
    ["imeta thumb hash does not match x", tag(...base(), `thumb /media/${other}.thumb.jpg`)],
  ]
  test.each(cases)("refuses: %s", (reason, tags) => {
    expect(validateImetaTags(tags, bases)).toBe(reason)
  })

  test("a non-media MIME with any local extension passes the extension check", () => {
    expect(validateImetaTags(tag(...base("pdf", "application/pdf")), bases)).toBeUndefined()
  })

  test("fallback may repeat; the first bad tag in a list wins", () => {
    expect(validateImetaTags(tag(...base(), "fallback a", "fallback b"), bases)).toBeUndefined()
    expect(validateImetaTags([...tag(...base()), ["imeta", "foo"], ["p", "x"]], bases)).toBe("disallowed imeta key: foo")
  })
})

/** In-test bucket: key -> head. */
const fakeBucket = (objects: ImetaObjectHead[]): ImetaBucket => ({
  head: async (key) => objects.find((o) => o.key === key) ?? null,
  list: async (options) => ({
    objects: objects.filter((o) => o.key.startsWith(options?.prefix ?? "")).slice(0, options?.limit ?? 1000),
  }),
})

const jpg: ImetaObjectHead = { key: `${sha}.jpg`, size: 347, customMetadata: { mime: "image/jpeg", ext: "jpg" } }
const mp4: ImetaObjectHead = { key: `${sha}.mp4`, size: 347, customMetadata: { mime: "video/mp4", ext: "mp4", duration: "3.5" } }
const poster: ImetaObjectHead = { key: `${other}.png`, size: 10, customMetadata: { mime: "image/png", ext: "png" } }

describe("verifyImetaBlobs", () => {
  test("accepts a matching stored blob and skips tags without x", async () => {
    expect(await verifyImetaBlobs(tag(...base()), fakeBucket([jpg]))).toBeUndefined()
    expect(await verifyImetaBlobs(tag("m image/jpeg"), fakeBucket([]))).toBeUndefined()
    expect(await verifyImetaBlobs(tag("x"), fakeBucket([]))).toBeUndefined()
  })

  test("nonexistent blob, including one stored without metadata", async () => {
    expect(await verifyImetaBlobs(tag(...base()), fakeBucket([]))).toBe(`imeta references nonexistent blob: ${sha}`)
    expect(await verifyImetaBlobs(tag(...base()), fakeBucket([{ key: `${sha}.jpg`, size: 1 }]))).toBe(
      `imeta references nonexistent blob: ${sha}`
    )
  })

  test("m mismatch and size mismatch", async () => {
    expect(await verifyImetaBlobs(tag(`x ${sha}`, "m image/png"), fakeBucket([jpg]))).toBe(
      "imeta m (image/png) does not match stored MIME (image/jpeg)"
    )
    expect(await verifyImetaBlobs(tag(`x ${sha}`, "size 348"), fakeBucket([jpg]))).toBe(
      "imeta size (348) does not match stored size (347)"
    )
    expect(await verifyImetaBlobs(tag(`x ${sha}`, "size 0"), fakeBucket([jpg]))).toBeUndefined()
  })

  test("duration within 0.1 s passes; beyond it is refused", async () => {
    expect(await verifyImetaBlobs(tag(`x ${sha}`, "duration 3.55"), fakeBucket([mp4]))).toBeUndefined()
    expect(await verifyImetaBlobs(tag(`x ${sha}`, "duration 3.7"), fakeBucket([mp4]))).toBe(
      "imeta duration (3.7) does not match stored duration (3.5)"
    )
    expect(await verifyImetaBlobs(tag(`x ${sha}`, "duration 99"), fakeBucket([jpg]))).toBeUndefined()
  })

  test("a thumb on a video has no thumbnail", async () => {
    expect(await verifyImetaBlobs(tag(`x ${sha}`, `thumb /media/${sha}.thumb.jpg`), fakeBucket([mp4]))).toBe(
      `imeta thumb references missing thumbnail: ${sha}`
    )
    expect(await verifyImetaBlobs(tag(`x ${sha}`, `thumb /media/${sha}.thumb.jpg`), fakeBucket([jpg]))).toBeUndefined()
  })

  test("poster checks", async () => {
    const withImage = (image: string): string[][] => tag(`x ${sha}`, `image ${image}`)
    expect(await verifyImetaBlobs(withImage(`/media/${other}.png`), fakeBucket([mp4, poster]))).toBeUndefined()
    expect(await verifyImetaBlobs(withImage("/media/nothex.png"), fakeBucket([mp4]))).toBe(
      "imeta image URL has no extractable hash: /media/nothex.png"
    )
    expect(await verifyImetaBlobs(withImage(`/media/${other}.png`), fakeBucket([mp4]))).toBe(
      `imeta image references nonexistent poster: ${other}`
    )
    const videoPoster: ImetaObjectHead = { key: `${other}.mp4`, size: 1, customMetadata: { mime: "video/mp4", ext: "mp4" } }
    expect(await verifyImetaBlobs(withImage(`/media/${other}.mp4`), fakeBucket([mp4, videoPoster]))).toBe(
      "imeta image poster MIME must be image type, got video/mp4"
    )
    expect(await verifyImetaBlobs(withImage(`/media/${other}.jpg`), fakeBucket([mp4, poster]))).toBe(
      "imeta image extension (jpg) does not match stored extension (png)"
    )
    expect(await verifyImetaBlobs(tag(`x ${sha}`, "image "), fakeBucket([mp4]))).toBeUndefined()
  })
})
