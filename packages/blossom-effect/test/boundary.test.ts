/**
 * Import boundary of blossom-effect (spec acceptance criterion BE-3).
 *
 * The package is platform-neutral: its source may import only `effect`, the
 * `@noble` crypto packages and its own files. Tests may also use Node built-ins
 * and the test runner. One src file may import the test runner too:
 * src/store/contract.ts, the BlobStore contract suite exported as
 * `blossom-effect/testing` for adapters to run (it is never imported by the
 * runtime entry points). Everything host-specific (the relay, Cloudflare, R2,
 * Postgres, WebSockets) reaches the package through Effect services.
 */
import { readdirSync, readFileSync, statSync } from "node:fs"
import { dirname, join, relative, resolve, sep } from "node:path"
import { fileURLToPath } from "node:url"
import { describe, expect, test } from "vite-plus/test"

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..")

const tsFiles = (dir: string): string[] =>
  readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return name === "node_modules" ? [] : tsFiles(path)
    return path.endsWith(".ts") ? [path] : []
  })

/** Every module specifier a file names: static imports, re-exports and side-effect imports. */
export const specifiers = (source: string): string[] => {
  const found: string[] = []
  const pattern = /\b(?:import|export)\b[^'"`;]*?\bfrom\s*["']([^"']+)["']|\bimport\s*["']([^"']+)["']|\bimport\s*\(\s*["']([^"']+)["']/g
  for (const match of source.matchAll(pattern)) {
    const spec = match[1] ?? match[2] ?? match[3]
    if (spec !== undefined) found.push(spec)
  }
  return found
}

const SOURCE_ALLOWED = (spec: string): boolean =>
  spec === "effect" || spec.startsWith("effect/") || spec.startsWith("@noble/") || spec.startsWith(".")

/** The one src file that may import the test runner: the reusable BlobStore contract suite. */
const CONTRACT_FILE = join("src", "store", "contract.ts")

const TEST_ALLOWED = (spec: string): boolean =>
  SOURCE_ALLOWED(spec) || spec.startsWith("node:") || spec === "vite-plus/test"

const violations = (dir: string, allowed: (spec: string, where: string) => boolean): string[] =>
  tsFiles(join(root, dir)).flatMap((file) =>
    specifiers(readFileSync(file, "utf8")).flatMap((spec) => {
      const where = relative(root, file)
      if (!allowed(spec, where)) return [`${where}: ${spec}`]
      if (spec.startsWith(".")) {
        const target = resolve(dirname(file), spec)
        if (target !== root && !target.startsWith(root + sep)) return [`${where}: ${spec} (leaves the package)`]
      }
      return []
    })
  )

describe("blossom-effect import boundary", () => {
  test("src imports only effect, @noble and its own files", () => {
    expect(violations("src", (spec, where) => SOURCE_ALLOWED(spec) || (where === CONTRACT_FILE && spec === "vite-plus/test"))).toEqual([])
  })

  test("only the contract suite imports the test runner from src, and no entry point but ./testing reaches it", () => {
    const runnerUsers = tsFiles(join(root, "src")).filter((file) => specifiers(readFileSync(file, "utf8")).includes("vite-plus/test"))
    expect(runnerUsers.map((file) => relative(root, file))).toEqual([CONTRACT_FILE])
    const importers = tsFiles(join(root, "src")).filter((file) =>
      specifiers(readFileSync(file, "utf8")).some((spec) => spec.startsWith(".") && resolve(dirname(file), spec.replace(/\.js$/, ".ts")) === join(root, CONTRACT_FILE))
    )
    expect(importers).toEqual([])
  })

  test("tests add only node: built-ins and the test runner", () => {
    expect(violations("test", TEST_ALLOWED)).toEqual([])
  })

  test("the specifier scan sees every import form", () => {
    // Built with a quote variable so this file's own scan does not see them.
    const q = '"'
    const source = [
      `import { a } from ${q}nostr-effect${q}`,
      `import type { B } from ${q}@cloudflare/workers-types${q}`,
      `export { c } from ${q}./c.js${q}`,
      `import ${q}ws${q}`,
      `import {\n  d,\n  e,\n} from ${q}postgres${q}`,
      `const f = await import(${q}cloudflare:workers${q})`,
    ].join("\n")
    expect(specifiers(source)).toEqual(["nostr-effect", "@cloudflare/workers-types", "./c.js", "ws", "postgres", "cloudflare:workers"])
    expect(specifiers(source).filter((s) => !SOURCE_ALLOWED(s))).toEqual([
      "nostr-effect",
      "@cloudflare/workers-types",
      "ws",
      "postgres",
      "cloudflare:workers",
    ])
  })
})
