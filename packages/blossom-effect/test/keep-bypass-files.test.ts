// Every file in fixtures/keep-bypass passed `keep` with its GPS intact
// (read by exiftool 13.71, some by Apple ImageIO) before the final review
// fixes. Each must now be refused by `keep` validation, and its `keep`
// sanitized copy must validate under `keep` with no location left.
import { readdirSync, readFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"
import { Effect } from "effect"
import { describe, expect, test } from "vite-plus/test"
import { inspect } from "../src/inspect/index.js"
import { sanitize } from "../src/sanitize/index.js"
import { MediaError, sniff, validateImage } from "../src/validate/index.js"

const dir = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "keep-bypass")
const files = readdirSync(dir).filter((f) => !f.startsWith("."))

const validate = (bytes: Uint8Array): string => {
  const kind = sniff(bytes)
  if (kind === undefined) return "unrecognised"
  try {
    validateImage(bytes, kind, 64 * 1024 * 1024, "keep")
    return "ok"
  } catch (error) {
    if (!(error instanceof MediaError)) throw error
    return error.message
  }
}

describe("keep bypass fixtures", () => {
  test("the fixture set is present", () => {
    expect(files.length).toBeGreaterThanOrEqual(13)
  })

  for (const file of files) {
    test(file, () => {
      const bytes = new Uint8Array(readFileSync(join(dir, file)))
      expect(validate(bytes)).not.toBe("ok")

      const out = Effect.runSync(sanitize(bytes, { mode: "keep" }))
      if (out.kind === "needs-reencode") throw new Error("unexpected needs-reencode")
      expect(validate(out.bytes)).toBe("ok")
      expect(inspect(out.bytes).hasLocation).toBe(false)
    })
  }
})
