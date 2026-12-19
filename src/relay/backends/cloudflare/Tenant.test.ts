import { describe, expect, test as it } from "vite-plus/test"
import worker from "./worker.js"
import {
  LOOPBACK_TENANT,
  allowedRelayUrls,
  hostnameOf,
  parseAllowedHosts,
  tenantKey,
  tenantKeyFromUrl,
} from "./Tenant.js"

describe("tenant host extraction", () => {
  it("lowercases and strips the port", () => {
    expect(hostnameOf("A.Example.COM:8443")).toBe("a.example.com")
    expect(tenantKeyFromUrl("https://Relay.Example.com:8443/events")).toBe("relay.example.com")
  })

  it("collapses loopback spellings into one tenant", () => {
    for (const u of ["http://127.0.0.1:8788/", "ws://localhost:3000/", "http://[::1]:9/"]) {
      expect(tenantKeyFromUrl(u)).toBe(LOOPBACK_TENANT)
    }
  })

  it("keeps other hosts, including *.localhost and IPs, distinct", () => {
    expect(tenantKeyFromUrl("http://a.localhost:8788/")).toBe("a.localhost")
    expect(tenantKeyFromUrl("http://b.localhost:8788/")).toBe("b.localhost")
    expect(tenantKeyFromUrl("http://10.0.0.5:80/")).toBe("10.0.0.5")
  })
})

describe("NIP-42 relay URLs per tenant", () => {
  const configured = ["ws://a.localhost:8788", "ws://b.localhost:8788", "ws://127.0.0.1:8788"]

  it("never lets one tenant accept another tenant's URL", () => {
    const a = allowedRelayUrls("a.localhost", ["a.localhost:8788"], configured)
    expect(a).toContain("ws://a.localhost:8788")
    expect(a.some((u) => u.includes("b.localhost"))).toBe(false)
    expect(a.some((u) => u.includes("127.0.0.1"))).toBe(false)
  })

  it("ignores authorities that belong to another tenant", () => {
    expect(allowedRelayUrls("a.localhost", ["b.localhost:1"], [])).toEqual([])
  })

  it("serves loopback with any loopback spelling", () => {
    const urls = allowedRelayUrls(tenantKey("localhost"), ["127.0.0.1:8788"], ["ws://localhost:8788"])
    expect(urls).toEqual(["ws://127.0.0.1:8788", "ws://localhost:8788"])
  })
})

describe("allowed hosts", () => {
  it("is undefined when unset and normalised when set", () => {
    expect(parseAllowedHosts(undefined)).toBeUndefined()
    expect([...parseAllowedHosts("A.localhost:3000, 127.0.0.1")!]).toEqual(["a.localhost", LOOPBACK_TENANT])
  })
})

describe("worker routing", () => {
  const names: string[] = []
  const ns = {
    idFromName: (n: string) => {
      names.push(n)
      return n
    },
    get: (id: string) => ({ fetch: async () => new Response(id) }),
  }
  const env = (extra: object = {}) => ({ NOSTR_RELAY: ns, ...extra }) as never

  it("names the DO after the lowercased host without the port", async () => {
    names.length = 0
    await worker.fetch(new Request("http://A.Localhost:8788/info"), env())
    await worker.fetch(new Request("http://b.localhost:8788/info"), env())
    await worker.fetch(new Request("http://127.0.0.1:8788/info"), env())
    expect(names).toEqual(["a.localhost", "b.localhost", LOOPBACK_TENANT])
  })

  it("fails closed for unmapped hosts but still serves static NIP-11", async () => {
    names.length = 0
    const e = env({ ALLOWED_HOSTS: "a.localhost" })
    const closed = await worker.fetch(new Request("http://x.localhost/"), e)
    expect(closed.status).toBe(404)
    expect(names).toEqual([])
    const nip11 = await worker.fetch(
      new Request("http://x.localhost/", { headers: { accept: "application/nostr+json" } }),
      e
    )
    expect(nip11.status).toBe(200)
    expect(names).toEqual(["!unmapped"])
  })
})
