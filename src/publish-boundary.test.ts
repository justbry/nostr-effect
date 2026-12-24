/**
 * The published package must not reach a private workspace package.
 *
 * `blossom-effect` is a private workspace package (packages/blossom-effect),
 * listed in devDependencies. nostr-effect publishes all of src/ as TypeScript
 * source, and consumers import those sources directly through the exports map.
 * If any file reachable from an exported entry point imported `blossom-effect`
 * (even a type-only import), installs of nostr-effect would fail, or resolve
 * whatever someone later publishes under that name.
 *
 * So: walk the static import graph from every export target and fail if it
 * names a private workspace package. The Durable Object relay lane may import
 * it, because no export reaches that lane (Alchemy bundles it from the
 * workspace). Spec: docs/2026-12-24-blossom-effect-package.md, BE-9.
 */
import { existsSync, readFileSync, statSync } from "node:fs"
import { dirname, join, relative, resolve } from "node:path"
import { fileURLToPath } from "node:url"
import { describe, expect, test } from "vite-plus/test"

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..")

/** Workspace packages that are never published. */
const PRIVATE_PACKAGES = ["blossom-effect"]

const specifiers = (source: string): string[] => {
  const found: string[] = []
  const pattern =
    /\b(?:import|export)\b[^'"`;]*?\bfrom\s*["']([^"']+)["']|\bimport\s*["']([^"']+)["']|\bimport\s*\(\s*["']([^"']+)["']/g
  for (const match of source.matchAll(pattern)) {
    const spec = match[1] ?? match[2] ?? match[3]
    if (spec !== undefined) found.push(spec)
  }
  return found
}

const isFile = (path: string): boolean => existsSync(path) && statSync(path).isFile()

/** Resolve a relative specifier the way the bundler config does (`.js` → `.ts`, directory → index). */
const resolveRelative = (from: string, spec: string): string | undefined => {
  const base = resolve(dirname(from), spec)
  const candidates = [
    base,
    base.replace(/\.js$/, ".ts"),
    base.replace(/\.mjs$/, ".mts"),
    `${base}.ts`,
    join(base, "index.ts"),
  ]
  return candidates.find((c) => isFile(c) && /\.(m?ts|tsx|d\.ts)$/.test(c))
}

const exportTargets = (): string[] => {
  const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as {
    exports: Record<string, string | Record<string, string>>
  }
  return Object.values(pkg.exports).flatMap((target) => (typeof target === "string" ? [target] : Object.values(target)))
}

interface Walk {
  readonly reached: Set<string>
  readonly offending: string[]
  readonly unresolved: string[]
}

const walk = (entries: readonly string[]): Walk => {
  const reached = new Set<string>()
  const offending: string[] = []
  const unresolved: string[] = []
  const queue = entries.map((e) => resolve(root, e))
  while (queue.length > 0) {
    const file = queue.pop()
    if (file === undefined || reached.has(file)) continue
    if (!isFile(file)) {
      unresolved.push(relative(root, file))
      continue
    }
    reached.add(file)
    for (const spec of specifiers(readFileSync(file, "utf8"))) {
      if (PRIVATE_PACKAGES.some((p) => spec === p || spec.startsWith(`${p}/`))) {
        offending.push(`${relative(root, file)}: ${spec}`)
      } else if (spec.startsWith(".")) {
        const target = resolveRelative(file, spec)
        if (target === undefined) unresolved.push(`${relative(root, file)}: ${spec}`)
        else queue.push(target)
      }
    }
  }
  return { reached, offending, unresolved }
}

describe("published entry points and private workspace packages", () => {
  const result = walk(exportTargets())

  test("no exported entry point reaches a private workspace package", () => {
    expect(result.offending).toEqual([])
  })

  test("every relative import on the published graph resolves", () => {
    // A walk that silently skipped files could miss an offending import.
    expect(result.unresolved).toEqual([])
  })

  test("the walk covers the export map", () => {
    expect(result.reached.size).toBeGreaterThan(exportTargets().length / 2)
  })

  test("the DO relay lane is not on the published graph", () => {
    const lane = [...result.reached].filter((f) => f.includes(join("src", "relay", "backends", "cloudflare")))
    expect(lane.map((f) => relative(root, f))).toEqual([])
  })
})
