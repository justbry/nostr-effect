import { describe, expect, test } from "vite-plus/test"
import { blobHeaders, descriptorFrom } from "../src/descriptor.js"

const sha = "c".repeat(64)

describe("descriptorFrom", () => {
  test("builds the URL from the request host and carries optional dim and duration", () => {
    const url = new URL("https://relay.test/upload")
    expect(descriptorFrom(url, sha, "mp4", { size: "10", mime: "video/mp4", uploaded: "5", dim: "2x2", duration: "1.5" })).toEqual({
      url: `https://relay.test/media/${sha}.mp4`,
      sha256: sha,
      size: 10,
      type: "video/mp4",
      uploaded: 5,
      dim: "2x2",
      duration: 1.5,
    })
    expect(descriptorFrom(url, sha, "bin", {})).toEqual({
      url: `https://relay.test/media/${sha}.bin`,
      sha256: sha,
      size: 0,
      type: "application/octet-stream",
      uploaded: 0,
    })
  })
})

describe("blobHeaders", () => {
  test("inline for image and video, attachment otherwise; extra headers first", () => {
    expect(blobHeaders("image/png", { "Access-Control-Allow-Origin": "*" })).toEqual({
      "Access-Control-Allow-Origin": "*",
      "Content-Type": "image/png",
      "Content-Disposition": "inline",
      "Cache-Control": "private, max-age=31536000, immutable",
      "Content-Security-Policy": "default-src 'none'",
      "X-Content-Type-Options": "nosniff",
      "Accept-Ranges": "bytes",
    })
    expect(blobHeaders("video/mp4", {})["Content-Disposition"]).toBe("inline")
    expect(blobHeaders("application/pdf", {})["Content-Disposition"]).toBe("attachment")
    expect(blobHeaders("image/png", { "Content-Type": "x" })["Content-Type"]).toBe("image/png")
  })
})
