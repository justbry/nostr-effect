import { describe, expect, test } from "vite-plus/test"
import { MediaError } from "../src/errors.js"
import {
  extInMediaUrl,
  hasHex64,
  hashInMediaUrl,
  isLocalMediaUrl,
  isMediaRoute,
  mediaBase,
  mediaBasesFromRelayUrls,
  parseMediaPath,
} from "../src/paths.js"

const sha = "ab".repeat(32)

const refusal = (segment: string): { status: number; message: string } | undefined => {
  try {
    parseMediaPath(segment)
    return undefined
  } catch (error) {
    if (!(error instanceof MediaError)) throw error
    return { status: error.status, message: error.message }
  }
}

describe("parseMediaPath", () => {
  test("bare hash, safe ext and thumb", () => {
    expect(parseMediaPath(sha)).toEqual({ sha256: sha, thumb: false })
    expect(parseMediaPath(`${sha}.jpg`)).toEqual({ sha256: sha, ext: "jpg", thumb: false })
    expect(parseMediaPath(`${sha}.mp4`)).toEqual({ sha256: sha, ext: "mp4", thumb: false })
    expect(parseMediaPath(`${sha}.abcd1234`)).toEqual({ sha256: sha, ext: "abcd1234", thumb: false })
    expect(parseMediaPath(`${sha}.thumb.jpg`)).toEqual({ sha256: sha, thumb: true })
    // "thumb" alone is a safe extension token, not a thumbnail path.
    expect(parseMediaPath(`${sha}.thumb`)).toEqual({ sha256: sha, ext: "thumb", thumb: false })
  })

  test("a refusal is a 404 not found", () => {
    const notFound = { status: 404, message: "not found" }
    for (const bad of [
      "",
      sha.toUpperCase(),
      `${sha.slice(0, 63)}g`,
      sha.slice(0, 63),
      `${sha}0`,
      `${sha}.JPG`,
      `${sha}.`,
      `${sha}.abcdefghi`,
      `${sha}.j-g`,
      `${sha}.thumb.png`,
      `${sha}.a.b`,
      `${sha}.thumb.jpg.x`,
      `.${sha}`,
    ]) {
      expect(refusal(bad), bad).toEqual(notFound)
    }
  })
})

describe("media URL helpers", () => {
  const bases = ["https://relay.test/media"]

  test("isLocalMediaUrl", () => {
    expect(isLocalMediaUrl(`/media/${sha}.jpg`, [])).toBe(true)
    expect(isLocalMediaUrl(`https://relay.test/media/${sha}.png`, bases)).toBe(true)
    expect(isLocalMediaUrl(`https://relay.test/media/${sha}.thumb.jpg`, bases)).toBe(true)
    expect(isLocalMediaUrl(`https://relay.test/media/${sha}`, bases)).toBe(false)
    expect(isLocalMediaUrl(`https://other.test/media/${sha}.jpg`, bases)).toBe(false)
    expect(isLocalMediaUrl(`/media/${sha}.jpg?x=1`, [])).toBe(false)
    expect(isLocalMediaUrl(`/media/${sha}.jpg#f`, [])).toBe(false)
    expect(isLocalMediaUrl(`/media/${sha}%2e.jpg`, [])).toBe(false)
    expect(isLocalMediaUrl(`/media/${sha}.JPG`, [])).toBe(false)
  })

  test("hashInMediaUrl and extInMediaUrl", () => {
    expect(hashInMediaUrl(`https://h/media/${sha}.jpg`)).toBe(sha)
    expect(hashInMediaUrl(`https://h/media/nothex.jpg`)).toBeUndefined()
    expect(hashInMediaUrl(`${sha}.jpg`)).toBe(sha)
    expect(extInMediaUrl(`https://h/media/${sha}.webp`)).toBe("webp")
    expect(extInMediaUrl(`https://h/media/${sha}.thumb.jpg`)).toBeUndefined()
    expect(extInMediaUrl(`https://h/media/${sha}`)).toBeUndefined()
  })

  test("hasHex64", () => {
    expect(hasHex64(sha)).toBe(true)
    expect(hasHex64(undefined)).toBe(false)
    expect(hasHex64(sha.toUpperCase())).toBe(false)
  })

  test("mediaBase and mediaBasesFromRelayUrls", () => {
    expect(mediaBase(new URL("https://relay.test:8443/x?y"))).toBe("https://relay.test:8443/media")
    expect(mediaBasesFromRelayUrls(["wss://a.test", "ws://b.test:7777/", "https://c.test", "http://d.test", "not a url"])).toEqual([
      "https://a.test/media",
      "http://b.test:7777/media",
      "https://c.test/media",
      "http://d.test/media",
    ])
  })
})

describe("isMediaRoute", () => {
  test("upload, read and everything else", () => {
    expect(isMediaRoute("PUT", "/upload")).toBe(true)
    expect(isMediaRoute("PUT", "/media/upload")).toBe(true)
    expect(isMediaRoute("GET", `/media/${sha}`)).toBe(true)
    expect(isMediaRoute("HEAD", `/media/${sha}.jpg`)).toBe(true)
    expect(isMediaRoute("POST", "/upload")).toBe(false)
    expect(isMediaRoute("GET", "/upload")).toBe(false)
    expect(isMediaRoute("PUT", `/media/${sha}`)).toBe(false)
    expect(isMediaRoute("DELETE", `/media/${sha}`)).toBe(false)
    expect(isMediaRoute("GET", "/media")).toBe(false)
  })
})
