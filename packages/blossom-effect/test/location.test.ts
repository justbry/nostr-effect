/**
 * `blossom-effect/sanitize/location`: the browser-safe location blanker
 * buzz-school's site editor calls before it names a picture by its hash.
 */
import { readFileSync } from "node:fs"
import { dirname, join, resolve } from "node:path"
import { fileURLToPath } from "node:url"
import { describe, expect, test } from "vite-plus/test"
import { inspect } from "../src/inspect/index.js"
import { blankLocation } from "../src/sanitize/location.js"
import { validateJpeg } from "../src/validate/jpeg.js"
import * as F from "./fixtures/media.js"

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..")

/** Module specifiers a file names (static imports and re-exports), as ./boundary.test.ts reads them. */
const specifiers = (source: string): string[] =>
  [...source.matchAll(/\b(?:import|export)\b[^'"`;]*?\bfrom\s*["']([^"']+)["']|\bimport\s*["']([^"']+)["']|\bimport\s*\(\s*["']([^"']+)["']/g)].flatMap((m) => {
    const spec = m[1] ?? m[2] ?? m[3]
    return spec === undefined ? [] : [spec]
  })

describe("blankLocation", () => {
  test.each([
    ["image/jpeg", () => F.cameraJpeg({ gps: true })],
    ["image/png", () => F.cameraPng({ gps: true })],
    ["image/webp", () => F.cameraWebp({ gps: true })],
  ] as const)("%s: location removed, camera kept, relay's keep check passes", (mime, make) => {
    const input = make()
    const r = blankLocation(input, mime)
    if (!r.ok) throw new Error(r.message)
    expect(r.mime).toBe(mime)
    expect(inspect(r.bytes).hasLocation).toBe(false)
    expect(inspect(r.bytes).items.some((i) => i.label === "Camera make" && i.value === "Canon")).toBe(true)
    expect(r.removed.length).toBeGreaterThan(0)
    expect(r.removed.every((i) => i.category === "location")).toBe(true)
  })

  test("a file without location comes back as the same bytes, nothing removed", () => {
    const input = F.cameraJpeg()
    const r = blankLocation(input)
    expect(r.ok && r.bytes === input && r.removed.length === 0).toBe(true)
  })

  test("orientation survives (keep keeps EXIF), so the photo is not shown sideways", () => {
    const r = blankLocation(F.cameraJpeg({ gps: true, orientation: 6 }))
    if (!r.ok) throw new Error(r.message)
    expect(inspect(r.bytes).items.some((i) => i.category === "orientation" && i.value === "rotated 90°")).toBe(true)
  })

  test("big-endian EXIF too", () => {
    const r = blankLocation(F.cameraJpeg({ gps: true, le: false }))
    if (!r.ok) throw new Error(r.message)
    expect(inspect(r.bytes).hasLocation).toBe(false)
    expect(() => validateJpeg(r.bytes, "keep")).not.toThrow()
  })

  test("refusals are values, never throws", () => {
    expect(blankLocation(F.cameraGif({ gps: true }))).toMatchObject({ ok: false, reason: "unsupported-type" })
    expect(blankLocation(F.PDF)).toMatchObject({ ok: false, reason: "unsupported-type" })
    expect(blankLocation(F.cameraPng(), "image/jpeg")).toMatchObject({ ok: false, reason: "type-mismatch" })
    expect(blankLocation(F.cameraJpeg({ gps: true }).subarray(0, 40))).toMatchObject({ ok: false, reason: "invalid-image" })
    let seed = 3
    const rnd = (n: number): number => {
      seed = (seed * 1103515245 + 12345) & 0x7fffffff
      return seed % n
    }
    for (const make of [() => F.cameraJpeg({ gps: true }), () => F.cameraPng({ gps: true }), () => F.cameraWebp({ gps: true })]) {
      for (let k = 0; k < 200; k++) {
        const b = make()
        for (let f = 0; f < 3; f++) b[rnd(b.length)] = rnd(256)
        const r = blankLocation(b)
        // Whatever the damage: either refused, or no location left.
        if (r.ok) expect(inspect(r.bytes).hasLocation).toBe(false)
      }
    }
  })
})

describe("the browser entry point", () => {
  /** Every file `src/sanitize/location.ts` reaches, by relative import. */
  const closure = (start: string): string[] => {
    const seen = new Set<string>()
    const visit = (file: string): void => {
      if (seen.has(file)) return
      seen.add(file)
      for (const spec of specifiers(readFileSync(file, "utf8"))) {
        if (spec.startsWith(".")) visit(resolve(dirname(file), spec.replace(/\.js$/, ".ts")))
      }
    }
    visit(start)
    return [...seen]
  }

  test("imports nothing but its own files: no effect, no @noble, no host API", () => {
    const outside = closure(join(root, "src", "sanitize", "location.ts")).flatMap((file) =>
      specifiers(readFileSync(file, "utf8"))
        .filter((spec) => !spec.startsWith("."))
        .map((spec) => `${file.slice(root.length + 1)}: ${spec}`)
    )
    expect(outside).toEqual([])
  })

  test("is exported as blossom-effect/sanitize/location", () => {
    const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as { exports: Record<string, string> }
    expect(pkg.exports["./sanitize/location"]).toBe("./src/sanitize/location.ts")
  })
})

describe("package.json for a consumer outside the workspace", () => {
  test("dependencies are exact versions equal to the workspace catalog", () => {
    const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as { dependencies: Record<string, string> }
    const workspace = readFileSync(join(root, "..", "..", "pnpm-workspace.yaml"), "utf8")
    for (const [name, version] of Object.entries(pkg.dependencies)) {
      expect(version).toMatch(/^\d+\.\d+\.\d+$/)
      const quoted = name.startsWith("@") ? `"${name}"` : name
      expect(workspace).toContain(`  ${quoted}: ${version}\n`)
    }
  })
})
