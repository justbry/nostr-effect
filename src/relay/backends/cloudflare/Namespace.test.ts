import { readdirSync, readFileSync, statSync } from "node:fs"
import { join, relative, sep } from "node:path"
import { describe, expect, test } from "vite-plus/test"
import { stubFor, tenantNamespace } from "./Namespace.js"
import worker from "./worker.js"
import { requestAdmission } from "./RelayAuthority.js"
import { handleRelayRequest } from "./mount.js"

const ROOT = join(import.meta.dirname, "..", "..", "..", "..")

const sourceFiles = (dir: string): string[] =>
  readdirSync(dir).flatMap((name) => {
    if (name === "node_modules" || name.startsWith(".")) return []
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return sourceFiles(path)
    return /\.(ts|mts|js|mjs)$/.test(name) ? [path] : []
  })

/** A namespace that records which spelling of the id every call used. */
const recordingNamespace = () => {
  const calls: string[] = []
  const stubOf = (label: string) => ({
    fetch: async (r: Request) => new Response(JSON.stringify({ label, url: r.url })),
  })
  const make = (prefix: string) => ({
    idFromName: (name: string) => {
      calls.push(`${prefix}:${name}`)
      return `${prefix}:${name}`
    },
    get: (id: string) => stubOf(id),
    jurisdiction: (j: string) => {
      calls.push(`jurisdiction:${j}`)
      return make(`${j}`)
    },
  })
  return { namespace: make("plain"), calls }
}

describe("tenantNamespace", () => {
  test("us: the jurisdiction namespace", () => {
    const { namespace, calls } = recordingNamespace()
    const ns = tenantNamespace({ NOSTR_RELAY: namespace as never, DO_JURISDICTION: "us" })
    expect(ns.idFromName("school.test")).toBe("us:school.test")
    expect(calls).toEqual(["jurisdiction:us", "us:school.test"])
  })

  test("unset and none: the plain namespace, jurisdiction never asked for", () => {
    for (const DO_JURISDICTION of [undefined, "none"]) {
      const { namespace, calls } = recordingNamespace()
      const ns = tenantNamespace({ NOSTR_RELAY: namespace as never, ...(DO_JURISDICTION === undefined ? {} : { DO_JURISDICTION }) })
      expect(ns).toBe(namespace)
      expect(ns.idFromName("school.test")).toBe("plain:school.test")
      expect(calls).toEqual(["plain:school.test"])
    }
  })

  test.each(["eu", "fedramp", "US", "none ", "", "true"])("a bad value (%j) throws", (value) => {
    const { namespace } = recordingNamespace()
    expect(() => tenantNamespace({ NOSTR_RELAY: namespace as never, DO_JURISDICTION: value })).toThrow("DO_JURISDICTION")
    expect(() => stubFor({ NOSTR_RELAY: namespace as never, DO_JURISDICTION: value }, "school.test")).toThrow("DO_JURISDICTION")
  })
})

describe("every path to a tenant object goes through the helper", () => {
  test("the Worker, the authority calls and the mount all use the US namespace when asked", async () => {
    const { namespace, calls } = recordingNamespace()
    const env = { NOSTR_RELAY: namespace, DO_JURISDICTION: "us", ALLOWED_HOSTS: "school.test" } as never
    await worker.fetch(new Request("https://school.test/info"), env)
    await handleRelayRequest(new Request("https://school.test/relay"), env, { instanceName: "global" })
    await requestAdmission(env, { tenant: "school.test", pubkey: "a".repeat(64) }).catch(() => undefined)
    expect(calls.filter((c) => c.startsWith("plain:"))).toEqual([])
    expect(calls.filter((c) => c.startsWith("us:")).sort()).toEqual(["us:global", "us:school.test", "us:school.test"])
  })

  test("a bad DO_JURISDICTION stops the Worker, the mount and the authority calls", async () => {
    const { namespace, calls } = recordingNamespace()
    const env = { NOSTR_RELAY: namespace, DO_JURISDICTION: "eu", ALLOWED_HOSTS: "school.test" } as never
    await expect(worker.fetch(new Request("https://school.test/info"), env)).rejects.toThrow("DO_JURISDICTION")
    await expect(handleRelayRequest(new Request("https://school.test/relay"), env)).rejects.toThrow("DO_JURISDICTION")
    await expect(requestAdmission(env, { tenant: "school.test", pubkey: "a".repeat(64) })).rejects.toThrow("DO_JURISDICTION")
    expect(calls).toEqual([])
  })

  test("no source file calls idFromName on NOSTR_RELAY, or at all, outside Namespace.ts", () => {
    const direct = /NOSTR_RELAY\s*\??\.\s*(idFromName|idFromString|newUniqueId|jurisdiction)\b/
    const anyCall = /\bidFromName\s*\(/
    const offenders: string[] = []
    for (const file of [...sourceFiles(join(ROOT, "src")), ...readdirSync(ROOT).filter((n) => /\.ts$/.test(n)).map((n) => join(ROOT, n))]) {
      const path = relative(ROOT, file).split(sep).join("/")
      if (path === "src/relay/backends/cloudflare/Namespace.ts" || path === "src/relay/backends/cloudflare/Namespace.test.ts") continue
      const text = readFileSync(file, "utf8")
      if (direct.test(text) || anyCall.test(text)) offenders.push(path)
    }
    expect(offenders).toEqual([])
  })
})
